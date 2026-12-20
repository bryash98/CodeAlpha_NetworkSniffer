import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw  # noqa: E402

import sniffer  # noqa: E402


def test_tcp_http_request_is_parsed():
    pkt = (Ether() / IP(src="10.0.0.5", dst="93.184.216.34") /
           TCP(sport=51000, dport=80, flags="PA") /
           Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"))
    info = sniffer.describe_packet(pkt)
    assert info["protocol"] == "TCP"
    assert (info["src"], info["dst"]) == ("10.0.0.5", "93.184.216.34")
    assert (info["sport"], info["dport"]) == (51000, 80)
    assert info["flags"] == "PSH,ACK"
    assert info["service"] == "HTTP"
    assert info["http"] == "GET /index.html HTTP/1.1"


def test_dns_query_is_extracted():
    pkt = (Ether() / IP(src="10.0.0.5", dst="8.8.8.8") /
           UDP(sport=40000, dport=53) /
           DNS(rd=1, qd=DNSQR(qname="example.com")))
    info = sniffer.describe_packet(pkt)
    assert info["protocol"] == "UDP"
    assert info["dns_query"] == "example.com"
    assert info["service"] == "DNS"


def test_icmp_and_arp():
    icmp = sniffer.describe_packet(IP(src="1.1.1.1", dst="2.2.2.2") / ICMP())
    assert icmp["protocol"] == "ICMP"

    arp = sniffer.describe_packet(Ether() / ARP(op=1, psrc="192.168.1.2", pdst="192.168.1.1"))
    assert arp["protocol"] == "ARP"
    assert arp["service"] == "who-has"


def test_payload_preview_masks_binary_and_truncates():
    assert sniffer.payload_preview(b"ab\x00\x01cd") == "ab..cd"
    assert sniffer.payload_preview(b"x" * 100, 10) == "x" * 10 + "..."


def test_decode_flags():
    assert sniffer.decode_flags("S") == "SYN"
    assert sniffer.decode_flags("SA") == "SYN,ACK"


def test_read_pcap_end_to_end(tmp_path, capsys):
    from scapy.all import wrpcap

    path = tmp_path / "demo.pcap"
    wrpcap(str(path), [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=22, flags="S"),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=5000, dport=123),
    ])
    assert sniffer.main(["-r", str(path)]) == 0
    out = capsys.readouterr().out
    assert "Captured 2 packets" in out
    assert "SSH" in out and "NTP" in out
