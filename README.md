# CodeAlpha_NetworkSniffer

**CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer**

A Python packet sniffer built with [scapy](https://scapy.net/). It captures live traffic
(or reads a `.pcap` file), breaks each packet into its layers and shows how data flows
through the network.

## What it shows for every packet

| Field | Example |
|---|---|
| Time, length | `20:31:07.482`, `74 bytes` |
| Protocol | TCP, UDP, ICMP, ARP |
| Source -> destination (IP:port) | `192.168.1.5:51000 -> 93.184.216.34:80` |
| TCP flags | `SYN,ACK` |
| Service guess from the port | `HTTP`, `SSH`, `DNS` ... |
| DNS query name | `example.com` |
| HTTP request/response line | `GET /index.html HTTP/1.1` |
| Payload preview | printable bytes only, binary shown as dots |

At the end it prints a summary: total packets, protocol counts and the top talkers.

## Setup

```bash
git clone https://github.com/bryash98/CodeAlpha_NetworkSniffer.git
cd CodeAlpha_NetworkSniffer
pip install -r requirements.txt
```

On Windows install [Npcap](https://npcap.com/) first. On Linux/macOS live capture needs root.

## Usage

```bash
sudo python3 sniffer.py                      # sniff on the default interface
sudo python3 sniffer.py -i eth0 -c 50        # 50 packets on eth0
sudo python3 sniffer.py -f "tcp port 80"     # BPF filter: only HTTP
sudo python3 sniffer.py -w capture.pcap      # save packets while sniffing
python3 sniffer.py -r capture.pcap           # analyse a saved file (no root needed)
python3 sniffer.py -r capture.pcap -q        # summary only
```

| Option | Meaning |
|---|---|
| `-i`, `--iface` | interface to sniff on |
| `-c`, `--count` | stop after N packets |
| `-f`, `--filter` | BPF capture filter |
| `-r`, `--read` | read from a pcap instead of sniffing |
| `-w`, `--write` | save packets to a pcap |
| `--payload N` | payload preview bytes (0 hides it) |
| `-q`, `--quiet` | print only the summary |

## Sample output

```
#1    20:31:07.482  TCP   192.168.1.5:51000 -> 93.184.216.34:80  (140 bytes)
       flags   : PSH,ACK
       service : HTTP
       http    : GET /index.html HTTP/1.1
       payload : GET /index.html HTTP/1.1..Host: example.com....

#2    20:31:07.510  UDP   192.168.1.5:40000 -> 8.8.8.8:53  (72 bytes)
       service : DNS
       dns     : example.com
```

## How it works

1. `scapy.sniff()` captures frames and hands each one to `Sniffer.handle()`.
2. `describe_packet()` walks the layers (Ethernet -> IP/IPv6/ARP -> TCP/UDP/ICMP -> DNS/Raw)
   and returns a flat dictionary. Keeping parsing separate from printing makes it testable.
3. `format_packet()` prints it; counters build the final summary.

Protocol basics this demonstrates: Ethernet frames carry IP packets, IP carries TCP/UDP/ICMP,
TCP uses flags (SYN, ACK, FIN...) for its handshake, and applications such as DNS and HTTP
sit on top identified by well-known ports.

## Tests

```bash
pytest -q
```

The tests build synthetic packets (HTTP request, DNS query, ICMP, ARP) and a small pcap, so
they run without root or a network.

## Legal / ethical note

Only capture traffic on networks you own or are explicitly authorised to monitor.
Sniffing other people's traffic without permission is illegal in most places.
