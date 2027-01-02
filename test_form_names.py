import unittest

from test_passwords_in_data import found

HEAD = b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"


class FormNameTests(unittest.TestCase):
    def test_common_names_for_the_password_field(self):
        for name in (b"pass", b"j_password", b"user%5Bpassword%5D", b"user[password]", b"login_password"):
            self.assertTrue(found(HEAD + b"u=a&" + name + b"=fake", 80), name)

    def test_fields_that_only_mention_a_password(self):
        for name in (b"show_password", b"passenger", b"password_reset"):
            self.assertEqual(found(HEAD + b"u=a&" + name + b"=1", 80), {}, name)


if __name__ == "__main__":
    unittest.main()
