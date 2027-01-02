#!/usr/bin/env python3
import argparse
import gzip
import zlib
import json
import os
import re
import socket
import struct
import sys
from collections import Counter
from pathlib import Path


def printable(raw: bytes) -> str:
    """Whoever sent the packet chose these bytes; show control characters as
    \\x1b so they cannot act on the terminal."""
    text = raw.decode("ascii", "replace")
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


def decode_dns_name(packet: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    jumped = False
    original_offset = offset
    seen = set()
    complete = False

    while offset < len(packet):
        if offset in seen:
            break
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            complete = True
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
            complete = bool(name)
            break
        offset += 1
        if offset + length > len(packet):
            break
        labels.append(printable(packet[offset:offset + length]))
        offset += length

    # Half a name, cut off by a snap length, would look like a different one.
    if not complete:
        return "", offset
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


def count_query(dns: bytes, dns_queries) -> None:
    flags, questions = struct.unpack(">HH", dns[2:6])
    if questions and not flags & 0x8000:
        query, _ = decode_dns_name(dns, 12)
        if query:
            # Case does not matter in DNS, and some resolvers mix it on purpose.
            dns_queries[query.lower()] += 1


# Connection attempts to this many ports of one host look like a scan.
SCAN_PORTS = 15


# Services that, unless upgraded afterwards, carry the password as readable text.
CLEARTEXT = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 389: "LDAP", 512: "rexec", 513: "rlogin",
             1883: "MQTT", 6379: "Redis"}


def note_attempt(frame, protocol, transport, pair, attempts) -> None:
    """Remember the port of a TCP SYN without ACK, which opens a connection."""
    if protocol == 6 and len(frame) >= transport + 14 and frame[transport + 13] & 0x12 == 0x02:
        attempts.setdefault(pair, set()).add(struct.unpack(">H", frame[transport + 2:transport + 4])[0])


def note_login(frame, protocol, transport, end, source, destination, seen) -> None:
    """Remember, for the unencrypted login ports, refusals, answers and what clients sent."""
    if protocol != 6 or len(frame) < transport + 20:
        return
    source_port, destination_port = struct.unpack(">HH", frame[transport:transport + 4])
    flags = frame[transport + 13]
    if source_port in CLEARTEXT:
        way = (f"{destination} -> {source}", source_port)
        if flags & 0x04:
            seen["reset"].add(way)
        elif flags & 0x12 == 0x12:
            seen["answered"].add(way)
    # Short Ethernet frames are padded, so the IP length says where the data ends.
    if destination_port in CLEARTEXT and min(end, len(frame)) > transport + (frame[transport + 12] >> 4) * 4:
        seen["sent"].add((f"{source} -> {destination}", destination_port))


HTTP_BASIC = re.compile(rb"(?i)\r\n(?:proxy-)?authorization:[ \t]*basic[ \t]+[a-z0-9+/]")
HTTP_REQUEST = re.compile(rb"[A-Z]{3,10} [^ \r\n]+ HTTP/1\.[01]\r\n")
# Also the names Java ("j_password") and Rails ("user[password]", usually encoded) give the field.
HTTP_FORM_PASSWORD = re.compile(
    rb"(?i)(?:^|&)(?:pass|pwd|passwd|(?:j_|user_|login_)?password|user(?:\[|%5b)password(?:\]|%5d))=[^&]")
# A sign-in sent as JSON, as most web and mobile apps do it.
HTTP_JSON_PASSWORD = re.compile(rb'(?i)"(?:pass|pwd|passwd|password)"[ \t\r\n]*:[ \t\r\n]*"[^"]')
# A password in the address of a request also ends up in server logs and browser history.
HTTP_URL_PASSWORD = re.compile(rb"(?i)[A-Z]{3,10} [^ \r\n?]*\?(?:[^ \r\n]*&)?(?:pass|pwd|passwd|password)=[^& \r\n]")
SMTP_PORTS = (25, 587, 2525)


def snmp_with_community(data: bytes) -> bool:
    """SNMP 1 and 2c send their password, the community string, as readable text."""
    if len(data) < 7 or data[0] != 0x30:
        return False
    at = 2 + (data[1] & 0x7F if data[1] & 0x80 else 0)
    # INTEGER version (0 or 1), then the community as an OCTET STRING.
    return data[at:at + 2] == b"\x02\x01" and data[at + 2:at + 3] in (b"\x00", b"\x01") and data[at + 3:at + 4] == b"\x04"


def note_password(frame, protocol, transport, end, pair, seen) -> None:
    """Remember connections where the data itself shows a password being sent as text.

    Only the kind is kept, never the password.
    """
    if protocol == 17 and len(frame) >= transport + 8:
        port = int.from_bytes(frame[transport + 2:transport + 4], "big")
        # Queries go to port 161; traps and informs, which carry it too, to 162.
        if port in (161, 162) and snmp_with_community(frame[transport + 8:end]):
            seen["shown"].add((pair, port, "SNMP community"))
    if protocol != 6 or len(frame) < transport + 20:
        return
    payload = frame[transport + (frame[transport + 12] >> 4) * 4:end]
    # PostgreSQL asks "send me the password itself" with this message, unless TLS hides it.
    if (int.from_bytes(frame[transport:transport + 2], "big") == 5432
            and payload.startswith(b"R\x00\x00\x00\x08\x00\x00\x00\x03")):
        client, _, server = pair.partition(" -> ")
        seen["shown"].add((f"{server} -> {client}", 5432, "PostgreSQL plain password"))
    port = int.from_bytes(frame[transport + 2:transport + 4], "big")
    # Headers end at the first empty line; a page that quotes one further down does not count.
    if HTTP_REQUEST.match(payload) and HTTP_BASIC.search(payload.split(b"\r\n\r\n")[0]):
        seen["shown"].add((pair, port, "HTTP Basic"))
    elif (payload.startswith(b"POST ") and HTTP_REQUEST.match(payload)
          and b"application/x-www-form-urlencoded" in payload.split(b"\r\n\r\n")[0].lower()
          and HTTP_FORM_PASSWORD.search(payload.partition(b"\r\n\r\n")[2])):
        seen["shown"].add((pair, port, "HTTP form password"))
    elif (payload.startswith((b"POST ", b"PUT ", b"PATCH ")) and HTTP_REQUEST.match(payload)
          and b"application/json" in payload.split(b"\r\n\r\n")[0].lower()
          and HTTP_JSON_PASSWORD.search(payload.partition(b"\r\n\r\n")[2])):
        seen["shown"].add((pair, port, "HTTP JSON password"))
    elif HTTP_URL_PASSWORD.match(payload) and HTTP_REQUEST.match(payload):
        seen["shown"].add((pair, port, "HTTP password in the address"))
    elif port in SMTP_PORTS and payload[:11].upper() in (b"AUTH PLAIN ", b"AUTH PLAIN\r", b"AUTH LOGIN ", b"AUTH LOGIN\r"):
        seen["shown"].add((pair, port, "SMTP login"))


def server_name(hello: bytes):
    """The server name in a TLS ClientHello; "" when there is none, None when more bytes are needed."""
    # Records may split a handshake message, so join them first.
    message, offset = b"", 0
    while offset + 5 <= len(hello) and hello[offset] == 22:
        size = int.from_bytes(hello[offset + 3:offset + 5], "big")
        message += hello[offset + 5:offset + 5 + size]
        offset += 5 + size
    if len(message) < 4:
        return None
    if message[0] != 1:
        return ""
    end = 4 + int.from_bytes(message[1:4], "big")

    def field(at, width):
        """A value of a length that the bytes before it give, and where the next one starts."""
        size = int.from_bytes(message[at:at + width], "big")
        return message[at + width:at + width + size], at + width + size

    _, at = field(38, 1)  # session id, after the version and the random bytes
    _, at = field(at, 2)  # cipher suites
    _, at = field(at, 1)  # compression methods
    at += 2  # length of all extensions
    while at + 4 <= end:
        kind = int.from_bytes(message[at:at + 2], "big")
        data, at = field(at + 2, 2)
        if at > len(message):
            break
        if kind == 0:
            size = int.from_bytes(data[3:5], "big")
            return printable(data[5:5 + size]).lower()
    return "" if len(message) >= end else None


def note_hello(frame, protocol, transport, pair, hellos, tls_names) -> None:
    """Count the server names asked for when a TLS connection opens."""
    if protocol != 6 or len(frame) < transport + 20:
        return
    payload = frame[transport + (frame[transport + 12] >> 4) * 4:]
    if not payload:
        return
    flow = (pair, frame[transport:transport + 4])
    sequence = int.from_bytes(frame[transport + 4:transport + 8], "big")
    if flow in hellos and hellos[flow][0] == sequence:
        data = hellos.pop(flow)[1] + payload
    elif payload[:2] == b"\x16\x03" and payload[5:6] in (b"\x01", b""):
        data = payload
    else:
        return
    name = server_name(data)
    if name:
        tls_names[name] += 1
    # Today's browsers often need two packets for this message.
    elif name is None and len(data) < 0x10000:
        hellos[flow] = ((sequence + len(payload)) & 0xFFFFFFFF, data)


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
            if len(frame) < transport + 20:
                return
            # Over TCP each message starts with two bytes giving its length.
            message = frame[transport + (frame[transport + 12] >> 4) * 4:]
            if destination_port == 53 and len(message) >= 14:
                count_query(message[2:], dns_queries)
        elif len(frame) >= transport + 20:
            protocols["DNS"] += 1
            count_query(frame[transport + 8:], dns_queries)
    elif protocol == 1:
        protocols["ICMP"] += 1
    elif protocol == 58:
        protocols["ICMPv6"] += 1


LINK_TYPES = (0, 1, 101, 108, 113, 228, 276)


def classic_records(data: bytes):
    """(link type, seconds, frame, length on the wire) for each packet; returns True if the file is cut off."""
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        endian = ">"
    network = struct.unpack(endian + "I", data[20:24])[0]
    if network not in LINK_TYPES:
        raise ValueError("Unsupported link type")
    offset = 24
    while offset + 16 <= len(data):
        seconds, _, captured_len, length = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + captured_len > len(data):
            return True
        yield network, seconds, data[offset:offset + captured_len], length
        offset += captured_len
    # A few leftover bytes mean the last record header was cut off.
    return 0 < len(data) - offset < 16


def pcapng_records(data: bytes):
    """The same for pcapng, the format Wireshark saves by default."""
    offset, endian, interfaces = 0, "<", []
    while offset + 12 <= len(data):
        if data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a":
            # A section starts: its byte order applies until the next one.
            endian = "<" if data[offset + 8:offset + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        kind, length = struct.unpack(endian + "II", data[offset:offset + 8])
        if length < 12 or length % 4 or offset + length > len(data):
            return True
        body = data[offset + 8:offset + length - 4]
        offset += length
        if kind == 1 and len(body) >= 8:
            interfaces.append((struct.unpack(endian + "H", body[:2])[0],
                               ticks_per_second(body[8:], endian)))
        elif kind == 6 and len(body) >= 20:
            number, high, low, captured_len = struct.unpack(endian + "IIII", body[:16])
            if number >= len(interfaces) or 20 + captured_len > len(body):
                return True
            network, ticks = interfaces[number]
            if network not in LINK_TYPES:
                raise ValueError("Unsupported link type")
            length = struct.unpack(endian + "I", body[16:20])[0]
            yield network, ((high << 32) | low) // ticks, body[20:20 + captured_len], length
        elif kind == 3 and interfaces and len(body) >= 4:
            network = interfaces[0][0]
            if network not in LINK_TYPES:
                raise ValueError("Unsupported link type")
            original_len = struct.unpack(endian + "I", body[:4])[0]
            yield network, None, body[4:4 + original_len], original_len
    return offset < len(data)


def ticks_per_second(options: bytes, endian: str) -> int:
    offset = 0
    while offset + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[offset:offset + 4])
        if code == 0:
            break
        if code == 9 and length == 1 and offset + 4 < len(options):
            value = options[offset + 4]
            return 2 ** (value & 0x7F) if value & 0x80 else 10 ** value
        offset += 4 + length + (-length % 4)
    return 10 ** 6


def summarize(path: Path, top: int = 25) -> dict:
    data = path.read_bytes()
    if data.startswith(b"\x1f\x8b"):
        try:
            data = gzip.decompress(data)
        except (EOFError, zlib.error) as error:
            raise ValueError(f"damaged gzip file: {error}") from None
    if len(data) < 24:
        raise ValueError("File is too small to be a PCAP")

    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        records, version = pcapng_records(data), "pcapng"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        records = classic_records(data)
        version = "%d.%d" % struct.unpack(endian + "HH", data[4:8])
    else:
        raise ValueError("Unsupported capture format; a PCAP or pcapng file is required")

    protocols = Counter()
    endpoints = Counter()
    dns_queries = Counter()
    ports = Counter()
    attempts = {}
    logins = {"reset": set(), "answered": set(), "sent": set(), "shown": set()}
    tls_names = Counter()
    hellos = {}
    packets = 0
    bytes_seen = 0
    truncated = False
    first_second = last_second = None

    def walk():
        nonlocal truncated
        truncated = yield from records

    for network, seconds, frame, length in walk():
        packets += 1
        if seconds is not None:
            first_second = seconds if first_second is None else min(first_second, seconds)
            last_second = seconds if last_second is None else max(last_second, seconds)
        # A capture made with a snap length keeps only the start of each packet.
        bytes_seen += max(length, len(frame))

        if network == 1:
            if len(frame) < 14:
                continue
            ether_type = struct.unpack(">H", frame[12:14])[0]
            ip_offset = 14
        elif network in (113, 276):
            # "Linux cooked" captures, what tcpdump -i any writes (v1 and v2).
            ip_offset, type_at = (16, 14) if network == 113 else (20, 0)
            if len(frame) < ip_offset:
                continue
            ether_type = struct.unpack(">H", frame[type_at:type_at + 2])[0]
        elif network in (0, 108):
            # BSD loopback, as from "tcpdump -i lo0" on macOS: four bytes of
            # address family, then the IP packet.
            ip_offset = 4
            version = frame[4] >> 4 if len(frame) > 4 else 0
            ether_type = {4: 0x0800, 6: 0x86DD}.get(version, 0)
        elif network == 101:
            # Raw IP: the version number in the first byte says which kind.
            ether_type = 0x86DD if frame[:1] and frame[0] >> 4 == 6 else 0x0800
            ip_offset = 0
        else:
            ether_type = 0x0800
            ip_offset = 0

        # VLAN tags, also two deep (QinQ) and in "cooked" captures.
        while ether_type in (0x8100, 0x88A8) and len(frame) >= ip_offset + 4:
            ether_type = struct.unpack(">H", frame[ip_offset + 2:ip_offset + 4])[0]
            ip_offset += 4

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
            note_attempt(frame, protocol, transport, f"{source} -> {destination}", attempts)
            note_hello(frame, protocol, transport, f"{source} -> {destination}", hellos, tls_names)
            total = struct.unpack(">H", frame[ip_offset + 2:ip_offset + 4])[0]
            # Zero when the network card splits the data after the capture point.
            end = ip_offset + total if total else len(frame)
            note_login(frame, protocol, transport, end, source, destination, logins)
            note_password(frame, protocol, transport, end, f"{source} -> {destination}", logins)

        elif ether_type == 0x0806:
            protocols["ARP"] += 1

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
            note_attempt(frame, protocol, transport, f"{source} -> {destination}", attempts)
            note_hello(frame, protocol, transport, f"{source} -> {destination}", hellos, tls_names)
            end = ip_offset + 40 + struct.unpack(">H", frame[ip_offset + 4:ip_offset + 6])[0]
            note_login(frame, protocol, transport, end, source, destination, logins)
            note_password(frame, protocol, transport, end, f"{source} -> {destination}", logins)

    scans = Counter({pair: len(found) for pair, found in attempts.items() if len(found) >= SCAN_PORTS})

    # A scan touches these ports too, without anyone logging in, and a refused connection
    # carries no password. Data sent counts even when the capture missed the opening.
    opened = {(pair, port) for pair, found in attempts.items() if pair not in scans for port in found & CLEARTEXT.keys()}
    used = (opened - (logins["reset"] - logins["answered"])) | logins["sent"]
    services = {}
    for pair, port in sorted(used):
        services.setdefault(pair, []).append(CLEARTEXT[port])
    for pair, port, kind in sorted(logins["shown"]):
        label = f"{kind} (port {port})"
        services.setdefault(pair, []).append(label)
    cleartext = {pair: ", ".join(names) for pair, names in services.items()}

    return {
        "truncated": truncated,
        "file": str(path),
        "pcap_version": version,
        "packets": packets,
        "duration_seconds": 0 if first_second is None else last_second - first_second,
        "bytes": bytes_seen,
        "protocols": dict(protocols.most_common()),
        "endpoints": dict(endpoints.most_common(top)),
        "dns_queries": dict(dns_queries.most_common(top)),
        "destination_ports": dict(ports.most_common(top)),
        "port_scans": dict(scans.most_common(top)),
        "cleartext_logins": dict(sorted(cleartext.items())[:top]),
        "tls_server_names": dict(tls_names.most_common(top)),
    }


def markdown(report):
    def cell(value):
        text = "".join(c if c.isprintable() else " " for c in str(value))
        # Names come from whoever sent the packet, and must not become a picture, link or tag.
        return re.sub(r"([\\|\[\]<`])", r"\\\1", text)

    lines = [f"**{cell(report['file'])}**: {report['packets']} packets, {report['bytes']} bytes, "
             f"{report['duration_seconds']} s"]
    if report["truncated"]:
        lines += ["", "The file is cut off; these numbers cover only the complete packets."]
    for title, key in (("Protocols", "protocols"), ("Top endpoints", "endpoints"),
                       ("Destination ports", "destination_ports"), ("Possible port scans", "port_scans"),
                       ("DNS queries", "dns_queries"),
                       ("TLS server names", "tls_server_names")):
        if report.get(key):
            lines += ["", f"| {title} | Count |", "|---|---|"]
            lines += [f"| {cell(name)} | {count} |" for name, count in report[key].items()]
    if report.get("cleartext_logins"):
        lines += ["", "| Connections that may send passwords unencrypted | Service |", "|---|---|"]
        lines += [f"| {cell(pair)} | {name} |" for pair, name in report["cleartext_logins"].items()]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline PCAP and pcapng protocol and DNS summary.")
    parser.add_argument("capture")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="as_json")
    output.add_argument("--markdown", action="store_true", help="tables for incident notes")
    parser.add_argument("--top", type=int, default=25, help="rows per list (default 25)")
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top must be at least 1")

    try:
        report = summarize(Path(args.capture), args.top)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2))
    elif args.markdown:
        print(markdown(report))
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
        if report["port_scans"]:
            print("Possible port scans (ports tried):")
            for pair, count in report["port_scans"].items():
                print(f"  {pair}: {count}")
        if report["cleartext_logins"]:
            print("Connections that may send passwords unencrypted:")
            for pair, name in report["cleartext_logins"].items():
                print(f"  {pair}: {name}")
        print("DNS queries:")
        for name, count in report["dns_queries"].items():
            print(f"  {name}: {count}")
        if report["tls_server_names"]:
            print("TLS server names:")
            for name, count in report["tls_server_names"].items():
                print(f"  {name}: {count}")
    return 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
