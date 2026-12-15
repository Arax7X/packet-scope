# PacketScope

![Python CI](https://github.com/Arax7X/packet-scope/actions/workflows/check.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/Arax7X/packet-scope)

PacketScope is an offline classic-PCAP summary tool for defensive traffic analysis.

## Features

- Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP, and DNS protocol counts
- Top source/destination endpoints
- Basic DNS query-name extraction
- JSON and text reports
- No packet crafting, active probing, or external dependencies

## Usage

```bash
python3 packet_scope.py capture.pcap
python3 packet_scope.py capture.pcap --json
```

Try the bundled synthetic capture:

```bash
python3 packet_scope.py examples/dns.pcap
```

## Development

```bash
python3 -m unittest test_packet_scope.py
python3 -m py_compile packet_scope.py
```
