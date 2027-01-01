import unittest

import packet_scope
from test_packet_scope import summary_of, tcp_frame


def frame(payload, port):
    data = bytearray(tcp_frame(payload))
    # The destination port: after Ethernet, IPv4 and the source port.
    data[36:38] = port.to_bytes(2, "big")
    return bytes(data)


def found(payload, port):
    return summary_of(frame(payload, port))["cleartext_logins"]


class PasswordInDataTests(unittest.TestCase):
    def test_http_basic_is_listed_without_the_password(self):
        request = b"GET /admin HTTP/1.1\r\nHost: a\r\nAuthorization: Basic dXNlcjpmYWtl\r\n\r\n"
        self.assertEqual(found(request, 8080), {"10.0.0.1 -> 10.0.0.2": "HTTP Basic (port 8080)"})

    def test_smtp_login_is_listed(self):
        self.assertEqual(found(b"AUTH LOGIN\r\n", 587), {"10.0.0.1 -> 10.0.0.2": "SMTP login (port 587)"})

    def test_tokens_and_quoted_headers_are_not(self):
        for payload, port in ((b"GET / HTTP/1.1\r\nAuthorization: Bearer abc\r\n\r\n", 80),
                              (b"POST / HTTP/1.1\r\n\r\nexample:\r\nAuthorization: Basic abc\r\n", 80),
                              (b"EHLO a.example\r\n", 25), (b"AUTH LOGIN\r\n", 9000)):
            self.assertEqual(found(payload, port), {}, payload)

    def test_form_password(self):
        head = b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
        self.assertEqual(found(head + b"user=a&password=fake", 80),
                         {"10.0.0.1 -> 10.0.0.2": "HTTP form password (port 80)"})
        self.assertEqual(found(head + b"user=a&password=", 80), {})

    def test_snmp_community(self):
        v2c = bytes.fromhex("3010020101040470726976a005020101")
        self.assertTrue(packet_scope.snmp_with_community(v2c))
        self.assertFalse(packet_scope.snmp_with_community(bytes.fromhex("3010020103300b0201")))


if __name__ == "__main__":
    unittest.main()
