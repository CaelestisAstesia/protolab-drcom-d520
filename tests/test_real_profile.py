import json
import tempfile
import time
import unittest
from ipaddress import IPv4Address
from pathlib import Path

from protolab_drcom_d520.codec import md5_a, md5_b
from protolab_drcom_d520.config import load_application_config
from protolab_drcom_d520.plugin import Decisions
from protolab_drcom_d520.real import RealServer
from protolab_drcom_d520.scenarios import builtin_scenario


ACCOUNTS = {
    "server": {
        "challenge_ttl_seconds": 10,
        "session_ttl_seconds": 90,
        "max_sessions_per_account": 1,
        "auth_version_hex": "2c00",
        "keep_alive_version_hex": "dc02",
        "control_check_status_hex": "20",
        "ipdog_hex": "01",
        "initial_month_traffic_kib": 14208,
        "initial_balance_cents": 10000,
        "credentials_are_fictional": True,
        "wire_profile": "real",
        "server_ipv4": "192.0.2.1",
        "module_version": 732,
    },
    "accounts": [
        {
            "username": "student-test", "password": "local-test-password",
            "enabled": True, "frozen": False, "require_dhcp": False,
            "expected_ipv4": "192.0.2.20",
            "expected_mac": "02:00:00:00:00:01",
            "bind_ipv4_and_mac": False, "max_sessions": 1, "balance_cents": 10000,
        },
        {
            "username": "fixture-user", "password": "local-test-password",
            "enabled": True, "frozen": False, "require_dhcp": False,
            "expected_ipv4": "192.0.2.20",
            "expected_mac": "02:00:00:00:00:01",
            "bind_ipv4_and_mac": False, "max_sessions": 1, "balance_cents": 10000,
        },
    ],
}

# Generate synthetic packets for the two login layouts and the keepalive exchange.
USERNAME = "fixture-user"
HOST_IP = IPv4Address("192.0.2.20")
MAC = bytes.fromhex("020000000001")


def synthetic_330_login() -> bytes:
    packet = bytearray(330)
    packet[0:3] = b"\x03\x01\x00"
    packet[3] = 20 + len(USERNAME)
    packet[4:20] = b"\x11" * 16
    packet[20:56] = USERNAME.encode("ascii") + b"\0" * (36 - len(USERNAME))
    packet[64:80] = b"\x22" * 16
    packet[81:85] = HOST_IP.packed
    packet[97:105] = b"\x33" * 8
    packet[310:312] = b"\x2c\x00"
    packet[312:314] = b"\x02\x0c"
    packet[314:318] = b"\x44" * 4
    packet[320:326] = MAC
    packet[328:330] = b"\x55\x66"
    return bytes(packet)


def synthetic_350_login() -> bytes:
    packet = bytearray(350)
    packet[:330] = synthetic_330_login()
    packet[310:312] = b"\x00\x00"
    packet[312:333] = b"\x00" * 21
    packet[331:333] = b"\x2c\x00"
    packet[333:335] = b"\x02\x0c"
    packet[335:350] = b"\x77" * 15
    return bytes(packet)


def make_ka1() -> bytes:
    packet = bytearray(42)
    packet[0] = 0xFF
    packet[1:17] = b"\xaa" * 16
    packet[20:36] = b"\xbb" * 16
    packet[36:38] = b"\x12\x34"
    return bytes(packet)


def make_ka2(serial: int, packet_type: int) -> bytes:
    packet = bytearray(40)
    packet[0:2] = bytes((0x07, serial))
    packet[2:5] = b"\x28\x00\x0b"
    packet[5] = packet_type
    packet[6:8] = b"\xdc\x02"
    packet[8:12] = b"\xcc" * 4
    if packet_type == 3:
        packet[28:32] = HOST_IP.packed
    return bytes(packet)


CHALLENGE = b"\x01\x01\x02\x00\x09" + bytes(15)
KA1 = make_ka1()
KA1_ONLINE = make_ka1()
KA2_BOOTSTRAP = make_ka2(0, 0)
KA2_MODULE_1 = make_ka2(1, 1)
KA2_MODULE_2 = make_ka2(2, 2)
KA2_ONLINE = make_ka2(7, 3)


class RealProfileTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        path = Path(self.temp.name) / "accounts.json"
        path.write_text(json.dumps(ACCOUNTS), encoding="utf-8")
        config = load_application_config(path)
        self.clock = 1000.0
        self.server = RealServer(
            config, builtin_scenario("normal"),
            clock=lambda: self.clock,
            random_bytes=lambda n: bytes.fromhex("01020304")[:n],
        )
        self.endpoint = ("192.0.2.20", 61440)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_extended_login_and_10_keepalives(self):
        response = await self.server.handle_datagram(CHALLENGE, self.endpoint)
        self.assertEqual(len(response), 76)
        self.assertEqual(response[0], 0x02)
        self.assertEqual(response[4:8], bytes.fromhex("01020304"))
        self.assertEqual(response[20:24], HOST_IP.packed)

        response = await self.server.handle_datagram(synthetic_330_login(), self.endpoint)
        self.assertEqual(len(response), 45)
        self.assertEqual(response[0], 0x04)
        self.assertEqual(response[33:37], HOST_IP.packed)
        self.assertEqual(self.server.sessions[self.endpoint].layout, 330)

        self.clock += 1
        response = await self.server.handle_datagram(KA1, self.endpoint)
        self.assertEqual(len(response), 72)
        self.assertEqual(self.server.sessions[self.endpoint].phase, "bootstrap_ka2")

        response = await self.server.handle_datagram(KA2_BOOTSTRAP, self.endpoint)
        self.assertEqual(len(response), 272)
        self.assertEqual(response[REAL_MODULE_OFFSET:REAL_MODULE_OFFSET + 2], b"MZ")
        self.assertEqual(response[REAL_MODULE_OFFSET + 0x80:REAL_MODULE_OFFSET + 0x82], b"\xdc\x02")
        self.assertEqual(self.server.sessions[self.endpoint].phase, "module")

        response = await self.server.handle_datagram(KA2_MODULE_1, self.endpoint)
        self.assertEqual(len(response), 40)
        response = await self.server.handle_datagram(KA2_MODULE_2, self.endpoint)
        self.assertEqual(len(response), 40)
        self.assertEqual(self.server.sessions[self.endpoint].phase, "online")

        for _ in range(10):
            self.clock += 20
            response = await self.server.handle_datagram(KA1_ONLINE, self.endpoint)
            self.assertEqual(len(response), 72)
            response = await self.server.handle_datagram(KA2_ONLINE, self.endpoint)
            self.assertEqual(len(response), 40)
        self.assertEqual(self.server.sessions[self.endpoint].phase, "online")

    async def test_password_extension_selects_ka1_even_at_overlapping_lengths(self):
        from protolab_drcom_d520.real_codec import parse_login, RealPacketError

        self.server.random_bytes = lambda n: bytes(range(n))
        for size in range(33):
            with self.subTest(extension_size=size):
                marker = 314 + size
                login = bytearray(((marker + 17) & ~3) + 2)
                login[:312] = synthetic_330_login()[:312]
                login[310:314] = bytes((0x32, 0, 0, size))
                login[marker:marker + 2] = bytes((2, 12))
                parsed = parse_login(bytes(login))
                self.assertTrue(parsed.password_extension)
                self.assertEqual(parsed.auth_version, bytes((0x32, 0)))
                with self.assertRaises(RealPacketError):
                    parse_login(bytes(login[:-1]))
        await self.server.handle_datagram(CHALLENGE, self.endpoint)
        reply = await self.server.handle_datagram(bytes(login), self.endpoint)
        ping = bytearray(KA1[:38])
        self.assertIsNone(await self.server.handle_datagram(bytes(ping), self.endpoint))
        ping[20:36] = reply[23:39]
        self.assertIsNone(await self.server.handle_datagram(bytes(ping) + bytes(4), self.endpoint))
        self.assertEqual(len(await self.server.handle_datagram(bytes(ping), self.endpoint)), 72)
        first = make_ka2(255, 1)
        second = await self.server.handle_datagram(first, self.endpoint)
        third = bytearray(make_ka2(0, 3))
        third[8:12] = b"next"
        third[16:24] = second[16:24]
        self.assertIsNone(await self.server.handle_datagram(bytes(third), self.endpoint))
        fold = 0
        for i in range(0, 40, 2):
            fold ^= int.from_bytes(third[i:i+2], "little")
        third[24:28] = (fold * 711).to_bytes(4, "little")
        fourth = await self.server.handle_datagram(bytes(third), self.endpoint)
        self.assertEqual((fourth[1], fourth[5], fourth[8:12]), (0, 4, b"next"))
        self.assertIsNone(await self.server.handle_datagram(bytes(third), self.endpoint))

    async def test_strict_mode_checks_real_digests(self):
        accounts = json.loads(json.dumps(ACCOUNTS))
        accounts["server"]["strict"] = True
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "accounts.json"
            path.write_text(json.dumps(accounts), encoding="utf-8")
            server = RealServer(
                load_application_config(path), builtin_scenario("normal"),
                clock=lambda: 1000.0,
                random_bytes=lambda n: bytes.fromhex("01020304")[:n],
            )
            self.assertEqual(len(await server.handle_datagram(CHALLENGE, self.endpoint)), 76)
            login = bytearray(synthetic_330_login())
            login[4:20] = md5_a(bytes.fromhex("01020304"), "local-test-password")
            login[64:80] = md5_b(bytes.fromhex("01020304"), "local-test-password")
            self.assertEqual(len(await server.handle_datagram(bytes(login), self.endpoint)), 45)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "accounts.json"
            path.write_text(json.dumps(accounts), encoding="utf-8")
            server = RealServer(
                load_application_config(path), builtin_scenario("normal"),
                clock=lambda: 1000.0,
                random_bytes=lambda n: bytes.fromhex("01020304")[:n],
            )
            self.assertEqual(len(await server.handle_datagram(CHALLENGE, self.endpoint)), 76)
            bad = bytearray(synthetic_330_login())
            self.assertIsNone(await server.handle_datagram(bytes(bad), self.endpoint))

    async def test_synthetic_350_login_layout(self):
        response = await self.server.handle_datagram(CHALLENGE, self.endpoint)
        self.assertEqual(len(response), 76)
        response = await self.server.handle_datagram(synthetic_350_login(), self.endpoint)
        self.assertEqual(len(response), 45)
        self.assertEqual(response[0], 0x04)
        self.assertEqual(self.server.sessions[self.endpoint].layout, 350)
        self.assertEqual(self.server.sessions[self.endpoint].auth_version, b"\x2c\x00")


    async def test_cli_core_dispatch_honours_real_profile(self):
        from protolab_drcom_d520.core import build_core
        from protolab_drcom_d520.server import ServerCore

        core = build_core(
            load_application_config(Path(self.temp.name) / "accounts.json"),
            builtin_scenario("normal"), None)
        self.assertIsInstance(core, RealServer)
        self.assertEqual(
            len(await core.handle_datagram(CHALLENGE, self.endpoint)), 76)

        legacy = json.loads(json.dumps(ACCOUNTS))
        legacy["server"]["wire_profile"] = "legacy"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "accounts.json"
            path.write_text(json.dumps(legacy), encoding="utf-8")
            core = build_core(load_application_config(path),
                              builtin_scenario("normal"), None)
            self.assertIsInstance(core, ServerCore)

    async def test_decisions_describe_observed_and_dropped(self):
        decisions = Decisions()
        decisions.begin()
        decisions.emit("login_success")
        self.assertIn("observed login_success", decisions.describe("login"))
        self.assertIn("unverified", decisions.describe("login"))

        decisions.begin()
        decisions.emit("datagram_dropped", details={"reason": "real_logout_unverified"})
        described = decisions.describe("logout")
        self.assertIn("dropped real_logout_unverified", described)
        self.assertIn("unverified", described)


REAL_MODULE_OFFSET = 32


if __name__ == "__main__":
    unittest.main()
