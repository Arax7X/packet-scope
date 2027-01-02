import unittest

import packet_scope


class MarkdownEscapeTest(unittest.TestCase):
    def test_a_name_stays_plain_text(self):
        report = {"file": "a.pcap", "packets": 1, "bytes": 1, "duration_seconds": 0, "truncated": False,
                  "dns_queries": {"![x](https://example.invalid/p) <img> `a` b|c": 1}}
        self.assertIn(r"!\[x\](https://example.invalid/p) \<img> \`a\` b\|c", packet_scope.markdown(report))


if __name__ == "__main__":
    unittest.main()
