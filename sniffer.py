#!/usr/bin/env python3
"""
CodeAlpha Task 1 - Basic Network Sniffer

Captures live network traffic (or reads a .pcap file), dissects each packet
and prints the useful parts: source/destination addresses, protocol, ports,
TCP flags, DNS queries and a safe preview of the payload.

Usage examples
--------------
    sudo python3 sniffer.py                       # sniff on the default interface
    sudo python3 sniffer.py -i eth0 -c 50         # 50 packets on eth0
    sudo python3 sniffer.py -f "tcp port 80"      # BPF capture filter
    sudo python3 sniffer.py -w capture.pcap       # also save to a pcap file
    python3 sniffer.py -r capture.pcap            # analyse an existing pcap (no root needed)

Only capture traffic on networks you own or have permission to monitor.
"""

import argparse
import sys
from collections import Counter
from datetime import datetime

from scapy.all import (  # type: ignore
    ARP,
    DNS,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    Raw,
    PcapWriter,
    rdpcap,
    sniff,
)

# Well known ports -> application protocol name (used to label traffic).
SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB",
    587: "SMTP-SUBMIT", 993: "IMAPS", 995: "POP3S", 3306: "MYSQL",
    3389: "RDP", 5432: "POSTGRES", 8080: "HTTP-ALT",
}

TCP_FLAGS = {
    "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
    "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR",
}

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")


def service_name(port):
    """Return the well-known service for a port, or an empty string."""
    return SERVICES.get(port, "")


def decode_flags(flags):
    """Turn scapy TCP flags (e.g. 'SA') into readable names ('SYN,ACK')."""
    text = str(flags)
    return ",".join(TCP_FLAGS[c] for c in text if c in TCP_FLAGS) or "NONE"


def payload_preview(raw_bytes, limit=64):
    """Printable preview of a payload. Non-printable bytes become dots."""
    chunk = raw_bytes[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return text + ("..." if len(raw_bytes) > limit else "")


def describe_packet(pkt, payload_bytes=64):
    """
    Dissect one packet into a flat dictionary.

    Keeping this separate from printing makes the logic easy to test and reuse.
    """
    info = {
        "time": datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3],
        "length": len(pkt),
        "protocol": "OTHER",
        "src": None,
        "dst": None,
        "sport": None,
        "dport": None,
        "flags": None,
        "service": "",
        "dns_query": None,
        "http": None,
        "payload": None,
        "src_mac": None,
        "dst_mac": None,
    }

    if pkt.haslayer(Ether):
        info["src_mac"] = pkt[Ether].src
        info["dst_mac"] = pkt[Ether].dst

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        info.update(protocol="ARP", src=arp.psrc, dst=arp.pdst)
        info["service"] = "who-has" if arp.op == 1 else "is-at"
        return info

    if pkt.haslayer(IP):
        info["src"], info["dst"] = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info["src"], info["dst"] = pkt[IPv6].src, pkt[IPv6].dst

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        info.update(protocol="TCP", sport=tcp.sport, dport=tcp.dport,
                    flags=decode_flags(tcp.flags))
        info["service"] = service_name(tcp.dport) or service_name(tcp.sport)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        info.update(protocol="UDP", sport=udp.sport, dport=udp.dport)
        info["service"] = service_name(udp.dport) or service_name(udp.sport)
    elif pkt.haslayer(ICMP):
        info["protocol"] = "ICMP"
        info["service"] = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"

    if pkt.haslayer(DNS) and pkt[DNS].qd is not None:
        try:
            question = pkt[DNS].qd
            # Newer scapy versions expose qd as a list of questions.
            if isinstance(question, list) or hasattr(question, "__getitem__") and not hasattr(question, "qname"):
                question = question[0]
            info["dns_query"] = question.qname.decode(errors="replace").rstrip(".")
            info["service"] = "DNS"
        except Exception:
            pass

    if pkt.haslayer(Raw):
        raw_bytes = bytes(pkt[Raw].load)
        if raw_bytes.startswith(HTTP_METHODS) or raw_bytes.startswith(b"HTTP/"):
            info["http"] = raw_bytes.split(b"\r\n", 1)[0].decode(errors="replace")
        if payload_bytes > 0:
            info["payload"] = payload_preview(raw_bytes, payload_bytes)

    return info


def format_packet(info, number):
    """One readable block per packet."""
    src = info["src"] or info["src_mac"] or "?"
    dst = info["dst"] or info["dst_mac"] or "?"
    if info["sport"] is not None:
        src, dst = f"{src}:{info['sport']}", f"{dst}:{info['dport']}"

    lines = [f"#{number:<4} {info['time']}  {info['protocol']:<5} {src} -> {dst}  ({info['length']} bytes)"]
    if info["flags"]:
        lines.append(f"       flags   : {info['flags']}")
    if info["service"]:
        lines.append(f"       service : {info['service']}")
    if info["dns_query"]:
        lines.append(f"       dns     : {info['dns_query']}")
    if info["http"]:
        lines.append(f"       http    : {info['http']}")
    if info["payload"]:
        lines.append(f"       payload : {info['payload']}")
    return "\n".join(lines)


class Sniffer:
    """Handles each captured packet, prints it and keeps running statistics."""

    def __init__(self, payload_bytes=64, quiet=False, pcap_out=None):
        self.payload_bytes = payload_bytes
        self.quiet = quiet
        self.count = 0
        self.protocols = Counter()
        self.talkers = Counter()
        self.writer = PcapWriter(pcap_out, append=False, sync=True) if pcap_out else None

    def handle(self, pkt):
        self.count += 1
        info = describe_packet(pkt, self.payload_bytes)
        self.protocols[info["protocol"]] += 1
        if info["src"]:
            self.talkers[info["src"]] += 1
        if self.writer:
            self.writer.write(pkt)
        if not self.quiet:
            print(format_packet(info, self.count))

    def summary(self):
        print("\n" + "=" * 60)
        print(f"Captured {self.count} packets")
        if self.protocols:
            print("Protocols :", ", ".join(f"{p}={n}" for p, n in self.protocols.most_common()))
        if self.talkers:
            top = ", ".join(f"{ip}({n})" for ip, n in self.talkers.most_common(5))
            print("Top talkers:", top)
        print("=" * 60)

    def close(self):
        if self.writer:
            self.writer.close()


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Basic network sniffer built with scapy (CodeAlpha Task 1).")
    p.add_argument("-i", "--iface", help="interface to sniff on (default: scapy's default)")
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (0 = run until Ctrl+C)")
    p.add_argument("-f", "--filter", default=None, help='BPF capture filter, e.g. "tcp port 80"')
    p.add_argument("-r", "--read", metavar="PCAP", help="read packets from a pcap file instead of sniffing")
    p.add_argument("-w", "--write", metavar="PCAP", help="also save captured packets to a pcap file")
    p.add_argument("--payload", type=int, default=64, help="payload preview bytes, 0 to hide (default 64)")
    p.add_argument("-q", "--quiet", action="store_true", help="only print the summary at the end")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    sniffer = Sniffer(payload_bytes=args.payload, quiet=args.quiet, pcap_out=args.write)

    try:
        if args.read:
            for pkt in rdpcap(args.read):
                sniffer.handle(pkt)
                if args.count and sniffer.count >= args.count:
                    break
        else:
            print("Sniffing... press Ctrl+C to stop.\n")
            sniff(iface=args.iface, filter=args.filter, prn=sniffer.handle,
                  count=args.count, store=False)
    except PermissionError:
        print("Permission denied: live capture needs root/administrator rights "
              "(try: sudo python3 sniffer.py).", file=sys.stderr)
        return 1
    except FileNotFoundError:
        print(f"File not found: {args.read}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.close()

    sniffer.summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
