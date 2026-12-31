import contextlib
import io
import struct
import tempfile
import unittest
from pathlib import Path

import packet_scope


def ethernet_ipv4_udp_dns(name: str = "example.com") -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = (20 + 8 + 12).to_bytes(2, "big")
    ip[8] = 64
    ip[9] = 17
    ip[12:16] = bytes([192, 168, 1, 10])
    ip[16:20] = bytes([8, 8, 8, 8])
    udp = struct.pack(">HHHH", 53000, 53, 20, 0)
    dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    dns += labels + b"\x00" + struct.pack(">HH", 1, 1)
    return ethernet + ip + udp + dns


def client_hello(name: str) -> bytes:
    host = name.encode()
    entry = b"\x00" + len(host).to_bytes(2, "big") + host
    names = len(entry).to_bytes(2, "big") + entry
    # A long unknown extension first, as browsers send large keys.
    extensions = (b"\x0a\x0a" + (1200).to_bytes(2, "big") + bytes(1200)
                  + b"\x00\x00" + len(names).to_bytes(2, "big") + names)
    body = (b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message


def tcp_frame(payload: bytes, sequence: int = 1000) -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = (40 + len(payload)).to_bytes(2, "big")
    ip[9] = 6
    ip[12:16] = bytes([10, 0, 0, 1])
    ip[16:20] = bytes([10, 0, 0, 2])
    tcp = struct.pack(">HHIIBBHHH", 40000, 443, sequence, 1, 0x50, 0x18, 1000, 0, 0)
    return ethernet + bytes(ip) + tcp + payload


def summary_of(*frames: bytes) -> dict:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "capture.pcap"
        data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        for frame in frames:
            data += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        path.write_bytes(data)
        return packet_scope.summarize(path)


class PacketScopeTests(unittest.TestCase):
    def test_lists_tls_server_names(self):
        report = summary_of(tcp_frame(client_hello("Login.Example.COM")))
        self.assertEqual(report["tls_server_names"], {"login.example.com": 1})
        self.assertIn("| TLS server names |", packet_scope.markdown(report))

    def test_reads_a_server_name_split_over_two_packets(self):
        hello = client_hello("example.org")
        report = summary_of(tcp_frame(hello[:700]), tcp_frame(hello[700:], sequence=1700))
        self.assertEqual(report["tls_server_names"], {"example.org": 1})

    def test_half_a_hello_and_other_tcp_data_give_no_server_name(self):
        hello = client_hello("example.org")
        report = summary_of(tcp_frame(hello[:-4]), tcp_frame(b"GET / HTTP/1.1\r\n"),
                            tcp_frame(b"\x16\x03\x01\x00\x02\x01\x00"))
        self.assertEqual(report["tls_server_names"], {})

    def test_summarizes_udp_dns_packet(self):
        frame = ethernet_ipv4_udp_dns()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            packet_header = struct.pack("<IIII", 0, 0, len(frame), len(frame))
            path.write_bytes(global_header + packet_header + frame)
            report = packet_scope.summarize(path)
            self.assertEqual(report["packets"], 1)
            self.assertIn("DNS", report["protocols"])
            self.assertIn("example.com", report["dns_queries"])

    def test_unreadable_file_is_an_error_when_run_as_an_installed_command(self):
        # The installed command imports the module and calls main(), so
        # nothing under "if __name__" runs.
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(packet_scope.main(["no-such-file.pcap"]), 1)
        self.assertIn("Error:", errors.getvalue())

    def test_rejects_empty_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.pcap"
            path.write_bytes(b"")
            with self.assertRaises(ValueError):
                packet_scope.summarize(path)

    def test_cut_off_and_raw_ipv6_captures(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
        frame = bytes([0x60]) + bytes(39)
        record = struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            path.write_bytes(header + record + record[:20])
            report = packet_scope.summarize(path)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["protocols"], {"IPv6": 1})

    def report(self, *frames, link=1):
        data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
        for frame in frames:
            data += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            path.write_bytes(data)
            return packet_scope.summarize(path)

    def test_dns_name_pointing_at_itself(self):
        frame = bytearray(ethernet_ipv4_udp_dns())
        frame[54:56] = bytes([0xC0, 12])
        self.assertEqual(self.report(bytes(frame))["packets"], 1)

    def test_answers_are_not_counted_as_queries(self):
        answer = bytearray(ethernet_ipv4_udp_dns())
        answer[44] |= 0x80
        report = self.report(ethernet_ipv4_udp_dns(), bytes(answer))
        self.assertEqual(report["dns_queries"], {"example.com": 1})

    def test_later_fragment_has_no_ports(self):
        frame = bytearray(ethernet_ipv4_udp_dns())
        frame[20:22] = (100).to_bytes(2, "big")
        report = self.report(bytes(frame))
        self.assertNotIn("DNS", report["protocols"])
        self.assertEqual(report["dns_queries"], {})

    def test_dns_over_ipv6(self):
        dns = ethernet_ipv4_udp_dns()[42:]
        ip = bytes([0x60, 0, 0, 0]) + (8 + len(dns)).to_bytes(2, "big") + bytes([17, 64]) + bytes(32)
        udp = struct.pack(">HHHH", 53000, 53, 8 + len(dns), 0)
        report = self.report(ip + udp + dns, link=101)
        self.assertEqual(report["dns_queries"], {"example.com": 1})

class Ports(unittest.TestCase):
    def test_destination_port_is_counted(self):
        frame = ethernet_ipv4_udp_dns()
        header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        record = struct.pack("<IIII", 0, 0, len(frame), len(frame))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.pcap"
            path.write_bytes(header + record + frame)
            self.assertEqual(packet_scope.summarize(path)["destination_ports"], {"53/udp": 1})

class Duration(unittest.TestCase):
    def test_seconds_between_first_and_last(self):
        frame = ethernet_ipv4_udp_dns()
        data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        for second in (100, 160):
            data += struct.pack("<IIII", second, 0, len(frame), len(frame)) + frame
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.pcap"
            path.write_bytes(data)
            self.assertEqual(packet_scope.summarize(path)["duration_seconds"], 60)

class Top(unittest.TestCase):
    def test_lists_are_limited(self):
        frame = ethernet_ipv4_udp_dns()
        data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        data += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.pcap"
            path.write_bytes(data)
            self.assertEqual(len(packet_scope.summarize(path, 1)["endpoints"]), 1)


class LinuxCooked(unittest.TestCase):
    def test_captures_from_tcpdump_on_any_interface(self):
        payload = ethernet_ipv4_udp_dns()[14:]
        headers = {113: bytes(14) + b"\x08\x00", 276: b"\x08\x00" + bytes(18)}
        for link, cooked in headers.items():
            frame = cooked + payload
            data = (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
                    + struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame)
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "any.pcap"
                path.write_bytes(data)
                report = packet_scope.summarize(path)
            self.assertIn("example.com", report["dns_queries"], link)
            self.assertIn("192.168.1.10", report["endpoints"], link)


class HostileName(unittest.TestCase):
    def test_control_characters_are_escaped(self):
        name, _ = packet_scope.decode_dns_name(b"\x05a\x1b[2J\x00", 0)
        self.assertEqual(name, "a\\x1b[2J")


def capture(*frames, network=101):
    """A classic capture holding the given raw frames."""
    import struct, tempfile
    from pathlib import Path
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, network)
    for frame in frames:
        data += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "c.pcap"
        path.write_bytes(data)
        return packet_scope.summarize(path)


def ipv6(next_header, payload):
    import struct
    return struct.pack(">IHBB", 6 << 28, len(payload), next_header, 64) + bytes(15) + b"\x01" + bytes(15) + b"\x02" + payload


class Ipv6Transport(unittest.TestCase):
    def test_ports_and_icmpv6(self):
        import struct
        tcp = struct.pack(">HH", 50000, 443) + bytes(16)
        ping = bytes([128, 0, 0, 0, 0, 0, 0, 0])
        report = capture(ipv6(6, tcp), ipv6(58, ping))
        self.assertEqual(report["destination_ports"], {"443/tcp": 1})
        self.assertEqual(report["protocols"]["ICMPv6"], 1)

    def test_extension_header_is_stepped_over(self):
        import struct
        udp = struct.pack(">HHHH", 50000, 123, 8, 0)
        hop_by_hop = bytes([17, 0, 0, 0, 0, 0, 0, 0])
        self.assertEqual(capture(ipv6(0, hop_by_hop + udp))["destination_ports"], {"123/udp": 1})


def pcapng(*frames):
    import struct
    def block(kind, body):
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHI", 101, 0, 0))
    for second, frame in enumerate(frames):
        ticks = (100 + second * 5) * 10**6
        data += block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    return data


class Pcapng(unittest.TestCase):
    def summary(self, data):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c.pcapng"
            path.write_bytes(data)
            return packet_scope.summarize(path)

    def test_packets_and_duration(self):
        frame = bytes([0x45]) + bytes(8) + bytes([1]) + bytes(10)
        report = self.summary(pcapng(frame, frame))
        self.assertEqual((report["packets"], report["duration_seconds"], report["truncated"]), (2, 5, False))
        self.assertEqual(report["protocols"]["ICMP"], 2)

    def test_cut_off_file_is_reported(self):
        report = self.summary(pcapng(bytes(20), bytes(20))[:-6])
        self.assertEqual((report["packets"], report["truncated"]), (1, True))

def classic(*frames, link=1, extra=0):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for frame in frames:
        data += struct.pack("<IIII", 0, 0, len(frame), len(frame) + extra) + frame
    return data


class ShortenedPackets(unittest.TestCase):
    summary = Pcapng.summary

    def test_bytes_count_the_length_on_the_wire(self):
        self.assertEqual(self.summary(classic(bytes(60), extra=1440))["bytes"], 1500)
class CutOffName(unittest.TestCase):
    summary = Pcapng.summary

    def test_half_a_name_is_not_listed(self):
        frame = ethernet_ipv4_udp_dns("www.example.com")
        for cut in (8, 12, 16):
            self.assertEqual(self.summary(classic(frame[:-cut], extra=cut))["dns_queries"], {}, cut)
        self.assertIn("www.example.com", self.summary(classic(frame))["dns_queries"])
class Arp(unittest.TestCase):
    summary = Pcapng.summary

    def test_arp_is_counted(self):
        frame = bytes.fromhex("ffffffffffff00112233445508060001080006040001") + bytes(20)
        self.assertEqual(self.summary(classic(frame))["protocols"], {"ARP": 1})
class Loopback(unittest.TestCase):
    summary = Pcapng.summary

    def test_macos_loopback_capture(self):
        ip = ethernet_ipv4_udp_dns()[14:]
        report = self.summary(classic(struct.pack("<I", 2) + ip, link=0))
        self.assertEqual(report["protocols"], {"IPv4": 1, "UDP": 1, "DNS": 1})
class DnsOverTcp(unittest.TestCase):
    summary = Pcapng.summary

    def test_the_name_is_listed(self):
        frame = ethernet_ipv4_udp_dns("tcp.example.com")
        message = frame[14 + 20 + 8:]
        tcp = struct.pack(">HHIIBBHHH", 50000, 53, 1, 1, 0x50, 0x18, 1000, 0, 0)
        ip = bytearray(frame[14:34])
        ip[9] = 6
        packet = frame[:14] + bytes(ip) + tcp + struct.pack(">H", len(message)) + message
        self.assertEqual(self.summary(classic(packet))["dns_queries"], {"tcp.example.com": 1})
class PortScans(unittest.TestCase):
    summary = Pcapng.summary

    def segment(self, port, flags, source=10, destination=20, reply=False):
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, 6
        ip[12:16] = bytes([10, 0, 0, destination if reply else source])
        ip[16:20] = bytes([10, 0, 0, source if reply else destination])
        ports = (port, 50000) if reply else (50000, port)
        tcp = struct.pack(">HHIIBBHHH", *ports, 1, 0, 0x50, flags, 1000, 0, 0)
        return bytes(12) + bytes([8, 0]) + bytes(ip) + tcp

    def test_many_ports_on_one_host(self):
        frames = [self.segment(port, 0x02) for port in range(20, 40)]
        report = self.summary(classic(*frames))
        self.assertEqual(report["port_scans"], {"10.0.0.10 -> 10.0.0.20": 20})

    def test_replies_and_repeats_are_not_a_scan(self):
        frames = [self.segment(port, 0x12, reply=True) for port in range(20, 40)]
        frames += [self.segment(443, 0x02) for _ in range(40)]
        self.assertEqual(self.summary(classic(*frames))["port_scans"], {})


class MarkdownTests(unittest.TestCase):
    def test_tables_escape_names_from_the_capture(self):
        import packet_scope
        report = {"file": "a.pcap", "packets": 1, "bytes": 2, "duration_seconds": 0, "truncated": False,
                  "protocols": {"UDP": 1}, "endpoints": {}, "destination_ports": {}, "port_scans": {},
                  "dns_queries": {"a|b\n.test": 1}}
        text = packet_scope.markdown(report)
        self.assertIn("| a\\|b .test | 1 |", text)
        self.assertNotIn("Top endpoints", text)


class VlanTests(unittest.TestCase):
    def summary(self, frame, link):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "v.pcap"
            path.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
                             + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)
            return packet_scope.summarize(path)

    def test_stacked_and_cooked_tags(self):
        packet = bytes(ethernet_ipv4_udp_dns())
        qinq = packet[:12] + bytes.fromhex("88a80064 810000c8") + packet[12:]
        cooked = bytes(14) + bytes.fromhex("8100 0064 0800") + packet[14:]
        for frame, link in ((qinq, 1), (cooked, 113)):
            report = self.summary(frame, link)
            self.assertEqual(report["dns_queries"], {"example.com": 1})
            self.assertEqual(report["destination_ports"], {"53/udp": 1})


class DnsCaseTests(unittest.TestCase):
    def test_mixed_case_is_one_name(self):
        frames = [ethernet_ipv4_udp_dns(name) for name in ("ExAmple.COM", "example.com")]
        data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        for frame in frames:
            data += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + bytes(frame)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.pcap"
            path.write_bytes(data)
            self.assertEqual(packet_scope.summarize(path)["dns_queries"], {"example.com": 2})


class CleartextTests(unittest.TestCase):
    def syn(self, port):
        frame = bytearray(tcp_frame(b""))
        frame[36:38] = port.to_bytes(2, "big")
        frame[47] = 0x02
        return bytes(frame)

    def test_a_connection_to_an_unencrypted_login_is_listed(self):
        report = summary_of(self.syn(23), self.syn(21), self.syn(443))
        self.assertEqual(report["cleartext_logins"], {"10.0.0.1 -> 10.0.0.2": "FTP, Telnet"})
        self.assertIn("unencrypted", packet_scope.markdown(report))
        self.assertEqual(summary_of(self.syn(443))["cleartext_logins"], {})

    def test_a_port_scan_is_not_reported_as_logins(self):
        report = summary_of(*[self.syn(port) for port in range(20, 40)])
        self.assertEqual(report["cleartext_logins"], {})


class GzipTests(unittest.TestCase):
    def test_a_gzipped_capture_is_read(self):
        import gzip
        frame = ethernet_ipv4_udp_dns()
        data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        data += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.pcap.gz"
            path.write_bytes(gzip.compress(data))
            self.assertEqual(packet_scope.summarize(path)["packets"], 1)
            path.write_bytes(gzip.compress(data)[:-6])
            with self.assertRaises(ValueError):
                packet_scope.summarize(path)


class CleartextUseTests(unittest.TestCase):
    def frame(self, source_port, destination_port, flags, payload=b"", reply=False):
        frame = bytearray(tcp_frame(payload))
        frame[26:34] = bytes([10, 0, 0, 2, 10, 0, 0, 1] if reply else [10, 0, 0, 1, 10, 0, 0, 2])
        frame[34:38] = struct.pack(">HH", source_port, destination_port)
        frame[47] = flags
        return bytes(frame)

    def test_a_refused_connection_is_not_listed(self):
        report = summary_of(self.frame(40000, 23, 0x02), self.frame(23, 40000, 0x14, reply=True) + bytes(6))
        self.assertEqual(report["cleartext_logins"], {})

    def test_a_session_already_open_is_listed(self):
        report = summary_of(self.frame(40000, 23, 0x18, b"secret\\r\\n"))
        self.assertEqual(report["cleartext_logins"], {"10.0.0.1 -> 10.0.0.2": "Telnet"})

    def test_padding_is_not_data(self):
        report = summary_of(self.frame(40000, 23, 0x10) + bytes(6))
        self.assertEqual(report["cleartext_logins"], {})


class OldRemoteShells(unittest.TestCase):
    def test_rexec_and_rlogin_are_login_services(self):
        self.assertEqual(packet_scope.CLEARTEXT[512], "rexec")
        self.assertEqual(packet_scope.CLEARTEXT[513], "rlogin")
        frame = bytearray(tcp_frame(b"secret"))
        frame[36:38] = (513).to_bytes(2, "big")
        self.assertEqual(summary_of(bytes(frame))["cleartext_logins"], {"10.0.0.1 -> 10.0.0.2": "rlogin"})


class PlainLdap(unittest.TestCase):
    def test_ldap_on_389_is_listed_and_ldaps_is_not(self):
        for port, expected in ((389, {"10.0.0.1 -> 10.0.0.2": "LDAP"}), (636, {})):
            frame = bytearray(tcp_frame(b"bind"))
            frame[36:38] = port.to_bytes(2, "big")
            self.assertEqual(summary_of(bytes(frame))["cleartext_logins"], expected)


if __name__ == "__main__":
    unittest.main()
