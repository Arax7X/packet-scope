import unittest

import packet_scope


class BrokerLoginTest(unittest.TestCase):
    def test_mqtt_and_redis_send_passwords_in_clear(self):
        self.assertEqual(packet_scope.CLEARTEXT[1883], "MQTT")
        self.assertEqual(packet_scope.CLEARTEXT[6379], "Redis")


if __name__ == "__main__":
    unittest.main()
