# PacketScope

PacketScope is an offline PCAP and pcapng summary tool for defensive traffic analysis.

## Features

- Ethernet, Linux cooked (`tcpdump -i any`), BSD loopback, VLAN, IPv4, IPv6, TCP, UDP, ICMP, and DNS protocol counts
- Top source/destination endpoints
- Basic DNS query-name extraction
- Server names from TLS connections
- Connections that may send passwords unencrypted: FTP (21), Telnet (23), POP3 (110), IMAP (143), LDAP (389), rexec (512) and rlogin (513), plus HTTP Basic on any port and SMTP logins on 25, 587 and 2525, read from the data (a request split before the password header is missed)
- Possible port scans: connection attempts to 15 or more ports of one host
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

## Ports and duration

The report lists destination ports and the number of seconds between the first and last packet.

## Shorter lists

`--top 5` shows five endpoints, ports and DNS names instead of 25.

## Markdown report

`--markdown` prints the summary as tables for an incident note.

## Install as a command

```sh
pipx install git+https://github.com/Arax7X/packet-scope
packet-scope --help
```

`pip install` works too, inside a virtual environment.

## TLS server names

Most traffic is encrypted, but the opening message of a TLS connection names the server. These names are listed under "TLS server names", which often shows more than DNS does. A connection that started before the capture, QUIC (HTTP/3) and Encrypted Client Hello do not show a name.
