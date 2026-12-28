#!/usr/bin/env python3
import argparse
import json
import socket
import struct
from collections import Counter
from pathlib import Path


def decode_dns_name(packet: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    jumped = False
    original_offset = offset
    seen = set()

    while offset < len(packet):
        if offset in seen:
            break
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            # A hostile packet can point a name at itself.
            name = decode_dns_name(packet, pointer, depth + 1)[0] if depth < 16 else ""
            labels.append(name)
            offset += 2
            jumped = True
            break
        offset += 1
        if offset + length > len(packet):
            break
        # Whoever sent the packet chose these bytes; show control characters as
        # \x1b so they cannot act on the terminal.
        label = packet[offset:offset + length].decode("ascii", "replace")
        labels.append("".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in label))
        offset += length
        if jumped:
            break

    if jumped:
        return ".".join(part for part in labels if part), offset
    return ".".join(labels), offset


def ipv4_address(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


def ipv6_address(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


def ipv6_payload(frame: bytes, ip_offset: int) -> tuple[int, int, bool]:
    """Step over extension headers: protocol, where it starts, and whether it is a later fragment."""
    protocol, offset = frame[ip_offset + 6], ip_offset + 40
    while protocol in (0, 43, 44, 51, 60) and len(frame) >= offset + 8:
        if protocol == 44:
            if struct.unpack(">H", frame[offset + 2:offset + 4])[0] & 0xFFF8:
                return frame[offset], offset + 8, True
            size = 8
        elif protocol == 51:
            size = (frame[offset + 1] + 2) * 4
        else:
            size = (frame[offset + 1] + 1) * 8
        protocol, offset = frame[offset], offset + size
    return protocol, offset, False


def count_transport(frame, protocol, transport, protocols, ports, dns_queries) -> None:
    """TCP, UDP, ICMP and DNS counts, the same for IPv4 and IPv6."""
    if protocol in (6, 17):
        name = "TCP" if protocol == 6 else "UDP"
        protocols[name] += 1
        if len(frame) < transport + (4 if protocol == 6 else 8):
            return
        source_port, destination_port = struct.unpack(">HH", frame[transport:transport + 4])
        ports[f"{destination_port}/{name.lower()}"] += 1
        if 53 not in (source_port, destination_port):
            return
        if protocol == 6:
            protocols["DNS"] += 1
        elif len(frame) >= transport + 20:
            protocols["DNS"] += 1
            dns = frame[transport + 8:]
            flags, questions = struct.unpack(">HH", dns[2:6])
            if questions and not flags & 0x8000:
                query, _ = decode_dns_name(dns, 12)
                if query:
                    dns_queries[query] += 1
    elif protocol == 1:
        protocols["ICMP"] += 1
    elif protocol == 58:
        protocols["ICMPv6"] += 1


def summarize(path: Path, top: int = 25) -> dict:
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("File is too small to be a PCAP")

    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    elif magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if magic == b"\x4d\x3c\xb2\xa1" else ">"
    else:
        raise ValueError("Unsupported capture format; classic PCAP is required")

    major, minor, _, _, _, network = struct.unpack(endian + "HHiIII", data[4:24])
    if network not in (1, 101, 113, 228, 276):
        raise ValueError("Unsupported link type")

    protocols = Counter()
    endpoints = Counter()
    dns_queries = Counter()
    ports = Counter()
    packets = 0
    bytes_seen = 0
    offset = 24
    truncated = False
    first_second = last_second = None

    while offset + 16 <= len(data):
        seconds, _, captured_len, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + captured_len > len(data):
            truncated = True
            break
        frame = data[offset:offset + captured_len]
        offset += captured_len
        packets += 1
        first_second = seconds if first_second is None else min(first_second, seconds)
        last_second = seconds if last_second is None else max(last_second, seconds)
        bytes_seen += len(frame)

        if network == 1:
            if len(frame) < 14:
                continue
            ether_type = struct.unpack(">H", frame[12:14])[0]
            ip_offset = 14
            if ether_type == 0x8100:
                if len(frame) < 18:
                    continue
                ether_type = struct.unpack(">H", frame[16:18])[0]
                ip_offset = 18
        elif network in (113, 276):
            # "Linux cooked" captures, what tcpdump -i any writes (v1 and v2).
            ip_offset, type_at = (16, 14) if network == 113 else (20, 0)
            if len(frame) < ip_offset:
                continue
            ether_type = struct.unpack(">H", frame[type_at:type_at + 2])[0]
        elif network == 101:
            # Raw IP: the version number in the first byte says which kind.
            ether_type = 0x86DD if frame[:1] and frame[0] >> 4 == 6 else 0x0800
            ip_offset = 0
        else:
            ether_type = 0x0800
            ip_offset = 0

        if ether_type == 0x0800:
            protocols["IPv4"] += 1
            if len(frame) < ip_offset + 20:
                continue
            version_ihl = frame[ip_offset]
            ihl = (version_ihl & 0x0F) * 4
            if ihl < 20 or len(frame) < ip_offset + ihl:
                continue
            protocol = frame[ip_offset + 9]
            source = ipv4_address(frame[ip_offset + 12:ip_offset + 16])
            destination = ipv4_address(frame[ip_offset + 16:ip_offset + 20])
            endpoints[source] += 1
            endpoints[destination] += 1

            transport = ip_offset + ihl
            # Later fragments carry data where the ports would be.
            if struct.unpack(">H", frame[ip_offset + 6:ip_offset + 8])[0] & 0x1FFF:
                protocols["IPv4 fragment"] += 1
                continue
            count_transport(frame, protocol, transport, protocols, ports, dns_queries)

        elif ether_type == 0x86DD:
            protocols["IPv6"] += 1
            if len(frame) < ip_offset + 40:
                continue
            source = ipv6_address(frame[ip_offset + 8:ip_offset + 24])
            destination = ipv6_address(frame[ip_offset + 24:ip_offset + 40])
            endpoints[source] += 1
            endpoints[destination] += 1
            protocol, transport, later_fragment = ipv6_payload(frame, ip_offset)
            if later_fragment:
                protocols["IPv6 fragment"] += 1
                continue
            count_transport(frame, protocol, transport, protocols, ports, dns_queries)

    # A few leftover bytes mean the last record header was cut off.
    truncated = truncated or 0 < len(data) - offset < 16

    return {
        "truncated": truncated,
        "file": str(path),
        "pcap_version": f"{major}.{minor}",
        "packets": packets,
        "duration_seconds": 0 if first_second is None else last_second - first_second,
        "bytes": bytes_seen,
        "protocols": dict(protocols.most_common()),
        "endpoints": dict(endpoints.most_common(top)),
        "dns_queries": dict(dns_queries.most_common(top)),
        "destination_ports": dict(ports.most_common(top)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline classic-PCAP protocol and DNS summary.")
    parser.add_argument("capture")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--top", type=int, default=25, help="rows per list (default 25)")
    args = parser.parse_args()
    if args.top < 1:
        parser.error("--top must be at least 1")

    try:
        report = summarize(Path(args.capture), args.top)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Capture: {report['file']}")
        if report["truncated"]:
            print("Warning: the file is cut off; these numbers cover only the complete packets")
        print(f"Packets: {report['packets']}")
        print(f"Bytes: {report['bytes']}")
        print(f"Duration: {report['duration_seconds']} s")
        print("Protocols:")
        for protocol, count in report["protocols"].items():
            print(f"  {protocol}: {count}")
        print("Top endpoints:")
        for endpoint, count in report["endpoints"].items():
            print(f"  {endpoint}: {count}")
        print("Destination ports:")
        for port, count in report["destination_ports"].items():
            print(f"  {port}: {count}")
        print("DNS queries:")
        for name, count in report["dns_queries"].items():
            print(f"  {name}: {count}")
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(main())
