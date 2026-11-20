#!/usr/bin/python3
"""Pure parser tests for the privileged route helper; performs no host changes."""
import importlib.util
import unittest

SPEC = importlib.util.spec_from_file_location("linux_route_helper", __file__.replace("_unittest.py", ".py"))
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)
KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
PROFILE = f"""[Interface]
PrivateKey = {KEY}
Address = 10.64.0.2/32, fd00::2/128
DNS = 10.64.0.1
[Peer]
PublicKey = {KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 25
"""


class ProfileParserTest(unittest.TestCase):
    def test_valid_profile_preserves_dns_addresses_and_forces_fwmark(self):
        parsed = HELPER.parse_profile(PROFILE)
        self.assertEqual(parsed["dns"], "10.64.0.1")
        self.assertEqual(parsed["addresses"], ["10.64.0.2/32", "fd00::2/128"])
        self.assertIn("FwMark = 51820", parsed["wg"])
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", parsed["wg"])

    def test_rejects_endpoint_hostname_that_could_leak_dns(self):
        profile = PROFILE.replace("192.0.2.1:51820", "vpn.example:51820")
        with self.assertRaises(RuntimeError):
            HELPER.parse_profile(profile)

    def test_rejects_missing_tunnel_dns(self):
        profile = PROFILE.replace("DNS = 10.64.0.1\n", "")
        with self.assertRaises(RuntimeError):
            HELPER.parse_profile(profile)

    def test_rejects_unknown_sections_and_settings(self):
        with self.assertRaises(RuntimeError):
            HELPER.parse_profile(PROFILE.replace("[Peer]", "[Unknown]"))


if __name__ == "__main__":
    unittest.main()
