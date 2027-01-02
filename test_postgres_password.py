import unittest

from test_packet_scope import summary_of, tcp_frame


def answer(payload, source_port=5432):
    data = bytearray(tcp_frame(payload))
    # The source port: after Ethernet and IPv4.
    data[34:36] = source_port.to_bytes(2, "big")
    return summary_of(bytes(data))["cleartext_logins"]


class PostgresPasswordTests(unittest.TestCase):
    def test_server_asks_for_the_password_itself(self):
        self.assertEqual(answer(bytes.fromhex("520000000800000003")),
                         {"10.0.0.2 -> 10.0.0.1": "PostgreSQL plain password (port 5432)"})

    def test_hashed_sign_in_is_not_listed(self):
        self.assertEqual(answer(bytes.fromhex("520000000c0000000500000000")), {})
        self.assertEqual(answer(b"R\x00\x00\x00\x17\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00"), {})


if __name__ == "__main__":
    unittest.main()
