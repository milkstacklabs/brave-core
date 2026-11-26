#!/usr/bin/python3
"""Pure parser tests for the privileged route helper; performs no host changes."""
import importlib.util
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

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


class MullvadProvisioningTest(unittest.TestCase):
    def test_helper_protocol_returns_only_profile_not_account(self):
        state = HELPER.State()
        with mock.patch.object(HELPER, "create_mullvad_profile",
                               return_value=PROFILE) as provision:
            result = state.request({
                "op": "mullvad_create",
                "route_id": "mullvad-provision",
                "account": "1234567890123456",
                "country": "se",
            }, 1000, 1000, 123)
        self.assertEqual(result, {"profile": PROFILE})
        provision.assert_called_once_with("1234567890123456", "se")

    def test_creates_profile_from_registered_key_and_selected_relay(self):
        relay_list = {
            "countries": [{
                "code": "se",
                "cities": [{
                    "relays": [{
                        "active": True,
                        "ipv4_addr_in": "198.51.100.8",
                        "public_key": KEY,
                    }]
                }],
            }]
        }
        with mock.patch.object(
                HELPER, "run",
                side_effect=[
                    SimpleNamespace(stdout=KEY),
                    SimpleNamespace(stdout=KEY),
                ]) as run, mock.patch.object(
                    HELPER, "_mullvad_request",
                    side_effect=[
                        b"10.64.0.2/32, fd00::2/128",
                        __import__("json").dumps(relay_list).encode(),
                    ]) as request:
            profile = HELPER.create_mullvad_profile("1234567890123456", "SE")
        self.assertIn(f"PrivateKey = {KEY}", profile)
        self.assertIn("Address = 10.64.0.2/32, fd00::2/128", profile)
        self.assertIn("Endpoint = 198.51.100.8:51820", profile)
        self.assertEqual(run.call_count, 2)
        self.assertIn(b"account=1234567890123456", request.call_args_list[0].kwargs["data"])

    def test_rejects_invalid_account_and_country_before_network(self):
        with mock.patch.object(HELPER, "_mullvad_request") as request:
            for account, country in (("123", "se"), ("1234567890123456", "swe")):
                with self.subTest(account=account, country=country):
                    with self.assertRaises(RuntimeError):
                        HELPER.create_mullvad_profile(account, country)
            request.assert_not_called()


class HandshakeEvidenceTest(unittest.TestCase):
    PEER = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    def test_accepts_fresh_handshake_for_expected_peer(self):
        self.assertEqual(
            HELPER.parse_latest_handshake(f"{self.PEER}\t1234\n",
                                          self.PEER, 1234),
            1234)

    def test_rejects_missing_or_stale_handshake(self):
        for timestamp, not_before in ((0, 0), (1233, 1234)):
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(RuntimeError, "missing or stale"):
                    HELPER.parse_latest_handshake(
                        f"{self.PEER}\t{timestamp}\n", self.PEER, not_before)

    def test_rejects_mismatched_or_ambiguous_peer(self):
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            HELPER.parse_latest_handshake("BBBB\t1234\n", self.PEER, 1234)
        with self.assertRaisesRegex(RuntimeError, "unexpected"):
            HELPER.parse_latest_handshake(
                f"{self.PEER}\t1234\n{self.PEER}\t1234\n", self.PEER, 1234)

    def test_rejects_invalid_timestamp(self):
        with self.assertRaisesRegex(RuntimeError, "invalid"):
            HELPER.parse_latest_handshake(
                f"{self.PEER}\tnot-a-timestamp\n", self.PEER, 1234)

    def make_route(self, output):
        route = HELPER.Route.__new__(HELPER.Route)
        route.p = {"peer_public_key": self.PEER}
        route.created_at = 1234
        route.cancelled = threading.Event()
        route.bound = True
        route.allowed = True
        route.process = SimpleNamespace(poll=lambda: None)
        route.nsrun = lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=output)
        return route

    def test_route_wait_accepts_only_handshake_from_its_fresh_interface(self):
        route = self.make_route(f"{self.PEER}\t1234\n")
        self.assertTrue(route.wait_for_handshake(1))

    def test_route_wait_times_out_and_honors_cancellation(self):
        route = self.make_route(f"{self.PEER}\t0\n")
        self.assertFalse(route.wait_for_handshake(0))

        route.cancelled.set()
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            route.wait_for_handshake(1)

    def test_route_wait_is_interrupted_by_concurrent_cancellation(self):
        route = self.make_route(f"{self.PEER}\t0\n")

        def observe_then_cancel(*args, **kwargs):
            route.cancelled.set()
            return SimpleNamespace(returncode=0, stdout=f"{self.PEER}\t0\n")

        route.nsrun = observe_then_cancel
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            route.wait_for_handshake(1)

    def test_route_wait_rejects_wrong_peer(self):
        route = self.make_route("BBBB\t1234\n")
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            route.wait_for_handshake(1)

    def test_protocol_request_is_bound_to_owned_route_lifecycle(self):
        state = HELPER.State()

        class OwnedRoute:
            owner_pid = 123
            ns = "cvrtest"
            lifecycle_token = "generation-token"
            bound = True
            allowed = True
            process = SimpleNamespace(poll=lambda: None)

            def wait_for_handshake(self, timeout):
                self.timeout = timeout
                return True

        state.routes["brtest"] = OwnedRoute()
        request = {
            "op": "verify_handshake",
            "route_id": "brtest",
            "tunnel_handle": "cvrtest",
            "lifecycle_token": "generation-token",
            "timeout_ms": 1000,
        }
        self.assertTrue(state.request(request, 1000, 1000, 123)
                        ["handshake_verified"])
        self.assertEqual(state.routes["brtest"].timeout, 1.0)

        request["lifecycle_token"] = "stale-generation"
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            state.request(request, 1000, 1000, 123)

    def test_protocol_request_rejects_unbounded_timeout(self):
        state = HELPER.State()

        class OwnedRoute:
            owner_pid = 123
            ns = "cvrtest"
            lifecycle_token = "generation-token"
            bound = True
            allowed = True
            process = SimpleNamespace(poll=lambda: None)

        state.routes["brtest"] = OwnedRoute()
        request = {
            "op": "verify_handshake",
            "route_id": "brtest",
            "tunnel_handle": "cvrtest",
            "lifecycle_token": "generation-token",
            "timeout_ms": 20001,
        }
        with self.assertRaisesRegex(RuntimeError, "timeout"):
            state.request(request, 1000, 1000, 123)


if __name__ == "__main__":
    unittest.main()
