import unittest

from test_passwords_in_data import found

HEAD = b"POST /api/login HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"


class JsonPasswordTests(unittest.TestCase):
    def test_json_sign_in(self):
        self.assertEqual(found(HEAD + b'{"user":"a","password": "fake"}', 80),
                         {"10.0.0.1 -> 10.0.0.2": "HTTP JSON password (port 80)"})

    def test_empty_or_other_fields_are_not(self):
        for body in (b'{"password":""}', b'{"password_policy":"strong"}', b'{"hasPassword":true}'):
            self.assertEqual(found(HEAD + body, 80), {}, body)


if __name__ == "__main__":
    unittest.main()
