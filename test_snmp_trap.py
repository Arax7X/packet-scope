import struct
import unittest

from test_packet_scope import summary_of


def datagram(port):
    trap = bytes.fromhex("3010020101040470726976a705020101")
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = (28 + len(trap)).to_bytes(2, "big")
    ip[9] = 17
    ip[12:16] = bytes([10, 0, 0, 1])
    ip[16:20] = bytes([10, 0, 0, 2])
    udp = struct.pack(">HHHH", 40000, port, 8 + len(trap), 0)
    return bytes.fromhex("00112233445566778899aabb0800") + bytes(ip) + udp + trap


class TrapTests(unittest.TestCase):
    def test_a_trap_shows_the_community_string_too(self):
        self.assertEqual(summary_of(datagram(162))["cleartext_logins"],
                         {"10.0.0.1 -> 10.0.0.2": "SNMP community (port 162)"})


if __name__ == "__main__":
    unittest.main()
