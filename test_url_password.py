import unittest

from test_passwords_in_data import found


class UrlPasswordTests(unittest.TestCase):
    def test_password_in_the_query(self):
        self.assertEqual(found(b"GET /login?user=a&password=fake HTTP/1.1\r\nHost: a\r\n\r\n", 80),
                         {"10.0.0.1 -> 10.0.0.2": "HTTP password in the address (port 80)"})

    def test_other_parameters_are_not(self):
        for line in (b"GET /reset?password= HTTP/1.1", b"GET /a?pwd_hint=x HTTP/1.1", b"GET /password=1 HTTP/1.1",
                     b"GET /a HTTP/1.1"):
            self.assertEqual(found(line + b"\r\nReferer: http://a/?password=1\r\n\r\n", 80), {}, line)


if __name__ == "__main__":
    unittest.main()
