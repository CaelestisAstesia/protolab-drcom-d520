import unittest
from dataclasses import replace

from protolab_drcom_d520.core import build_core
from protolab_drcom_d520.models import ApplicationConfig
from protolab_drcom_d520.official import OfficialServer
from protolab_drcom_d520.official_codec import build_ka2_type6
from protolab_drcom_d520.official_features import Type6MetadataFeature
from protolab_drcom_d520.scenarios import ScenarioError, builtin_scenario
from server_fixtures import (
    FakeClock,
    fictional_account,
    server_config,
)
from test_real_profile import HOST_IP, synthetic_330_login, synthetic_350_login


def stamp_type3(packet):
    fold = 0
    packet[24:28] = bytes(4)
    for offset in range(0, 40, 2):
        fold ^= int.from_bytes(packet[offset:offset + 2], "little")
    packet[24:28] = (fold * 711).to_bytes(4, "little")


class OfficialProfileTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.endpoint = ("127.0.0.1", 50000)
        account = replace(fictional_account(), username="fixture-user")
        base = server_config(account)
        self.config = ApplicationConfig(
            server=replace(base.server, wire_profile="official"),
            accounts=base.accounts,
        )
        self.server = OfficialServer(
            self.config,
            builtin_scenario("normal"),
            clock=self.clock,
            random_bytes=lambda size: bytes(range(1, size + 1)),
        )

    def test_fault_scenarios_require_legacy_profile(self):
        for profile in ("real", "official"):
            with self.subTest(profile=profile):
                config = replace(self.config, server=replace(self.config.server, wire_profile=profile))
                with self.assertRaisesRegex(ScenarioError, "fault scenarios require the legacy"):
                    build_core(config, builtin_scenario("flaky-login"), self.server.trace)

    async def challenge(self):
        return await self.server.handle_datagram(
            b"\x01\x05\x97\xdd\x32" + b"\0" * 15, self.endpoint)

    async def login(self):
        challenge = await self.challenge()
        self.assertEqual(len(challenge), 44)
        self.assertEqual(challenge[8:14], b"\x2c\x00\x2c\x00\xdc\x02")
        packet = bytearray(synthetic_350_login())
        packet[310:312] = b"\x32\x00"
        packet[313] = 19
        return await self.server.handle_datagram(bytes(packet), self.endpoint)

    async def test_login_ka1_and_ka2_cycle(self):
        response = await self.login()
        self.assertEqual(len(response), 64)
        self.assertEqual(response[0], 0x04)
        session = self.server.sessions[self.endpoint]
        self.assertEqual(session.auth_version, b"\x32\x00")
        auth_info = response[23:39]

        ka1 = bytearray(38)
        ka1[0] = 0xFF
        ka1[17:20] = b"\0" * 3
        ka1[20:36] = auth_info
        ka1[36:38] = b"\x2b\x57"
        ka1_response = await self.server.handle_datagram(bytes(ka1), self.endpoint)
        self.assertEqual(ka1_response, b"\x07" + b"\0" * 19)

        type1 = bytearray(40)
        type1[0] = 7
        type1[1] = 0
        type1[2:5] = b"\x28\x00\x0b"
        type1[5] = 1
        type1[6:8] = b"\x0f\x27"
        type1[8:12] = b"\x11\x22\x33\x44"
        type2 = await self.server.handle_datagram(bytes(type1), self.endpoint)
        self.assertEqual(len(type2), 40)
        self.assertEqual(type2[5], 2)
        self.assertEqual(type2[1], 0)
        self.assertEqual(type2[8:12], type1[8:12])
        self.assertEqual(session.official_phase, "type3")

        type3 = bytearray(40)
        type3[0] = 7
        type3[1] = 1
        type3[2:5] = b"\x28\x00\x0b"
        type3[5] = 3
        type3[6:8] = type2[6:8]
        type3[8:12] = b"\x55\x66\x77\x88"
        type3[16:24] = type2[16:24]
        type3[28:32] = HOST_IP.packed
        self.assertIsNone(await self.server.handle_datagram(bytes(type3), self.endpoint))
        stamp_type3(type3)
        type4 = await self.server.handle_datagram(bytes(type3), self.endpoint)
        self.assertEqual(len(type4), 40)
        self.assertEqual(type4[5], 4)
        self.assertEqual(type4[1], 1)
        self.assertEqual(type4[8:12], type3[8:12])
        self.assertEqual(session.official_phase, "online")

        for round_number in range(2, 13):
            type1[1] = 2 * (round_number - 1)
            type1[6:8] = bytes.fromhex("ffff" if round_number == 11 else "0f27")
            second = await self.server.handle_datagram(bytes(type1), self.endpoint)
            self.assertEqual(second[5], 2)
            type3[1] = type1[1] + 1
            type3[16:24] = second[16:24]
            stamp_type3(type3)
            fourth = await self.server.handle_datagram(bytes(type3), self.endpoint)
            self.assertEqual(fourth[5], 4)

    async def test_type6_metadata_server_path(self):
        self.server.config = ApplicationConfig(
            server=replace(self.config.server, official_metadata=True),
            accounts=self.config.accounts,
        )
        self.server.features = (Type6MetadataFeature(),)
        await self.login()
        type1 = bytearray(40)
        type1[0] = 7
        type1[2:5] = b"\x28\x00\x0b"
        type1[5] = 1
        type1[6:8] = b"\x27\x0f"
        type1[8:12] = b"\x11\x22\x33\x44"
        type6 = await self.server.handle_datagram(bytes(type1), self.endpoint)
        self.assertEqual(len(type6), 40)
        self.assertEqual(type6[5], 6)
        self.assertEqual(type6[16:20], b"\x00\x02\x00\x00")

        type3 = bytearray(40)
        type3[0] = 7
        type3[1] = 1
        type3[2:5] = b"\x28\x00\x0b"
        type3[5] = 3
        type3[6:8] = b"\x27\x0f"
        type3[8:12] = b"\x55\x66\x77\x88"
        type3[28:32] = self.server.sessions[self.endpoint].reported_ipv4.packed
        self.assertIsNone(await self.server.handle_datagram(bytes(type3), self.endpoint))
        stamp_type3(type3)
        type4 = await self.server.handle_datagram(bytes(type3), self.endpoint)
        self.assertEqual(type4[5], 4)
        self.assertEqual(type4[8:12], type3[8:12])

    def test_type6_metadata_shape(self):
        response = build_ka2_type6(0, 0x0F27, b"\x11\x22\x33\x44", 0x200)
        self.assertEqual(len(response), 40)
        self.assertEqual(response[5], 6)
        self.assertEqual(response[6:8], b"\x27\x0f")
        self.assertEqual(response[8:12], b"\x11\x22\x33\x44")
        self.assertEqual(response[16:20], b"\x00\x02\x00\x00")

    async def test_rejects_wrong_challenge_marker(self):
        request = bytearray(b"\x01\x05\x97\xdd\x00" + b"\0" * 15)
        self.assertIsNone(await self.server.handle_datagram(bytes(request), self.endpoint))

    async def test_rejects_type3_wrong_challenge(self):
        await self.login()
        session = self.server.sessions[self.endpoint]
        type1 = bytearray(40)
        type1[0] = 7
        type1[2:5] = b"\x28\x00\x0b"
        type1[5] = 1
        type1[6:8] = b"\x27\x0f"
        type1[8:12] = b"\x11\x22\x33\x44"
        type2 = await self.server.handle_datagram(bytes(type1), self.endpoint)
        type3 = bytearray(40)
        type3[0] = 7
        type3[1] = 1
        type3[2:5] = b"\x28\x00\x0b"
        type3[5] = 3
        type3[6:8] = type2[6:8]
        type3[8:12] = b"\x55\x66\x77\x88"
        copy_challenge = bytearray(type2[16:24])
        copy_challenge[0] ^= 1
        type3[16:24] = copy_challenge
        type3[28:32] = session.reported_ipv4.packed
        stamp_type3(type3)
        self.assertIsNone(await self.server.handle_datagram(bytes(type3), self.endpoint))

    async def test_rejects_wrong_login_auth_version(self):
        challenge = await self.challenge()
        self.assertEqual(len(challenge), 44)
        packet = bytearray(synthetic_350_login())
        self.assertIsNone(await self.server.handle_datagram(synthetic_330_login(), self.endpoint))
        packet[313] = 19
        packet[310:312] = b"\x33\x00"
        self.assertIsNone(await self.server.handle_datagram(bytes(packet), self.endpoint))

    async def test_rejects_type3_wrong_version(self):
        await self.login()
        session = self.server.sessions[self.endpoint]
        type1 = bytearray(40)
        type1[0] = 7
        type1[2:5] = b"\x28\x00\x0b"
        type1[5] = 1
        type1[6:8] = b"\x27\x0f"
        type1[8:12] = b"\x11\x22\x33\x44"
        type2 = await self.server.handle_datagram(bytes(type1), self.endpoint)
        type3 = bytearray(40)
        type3[0] = 7
        type3[1] = 1
        type3[2:5] = b"\x28\x00\x0b"
        type3[5] = 3
        type3[6:8] = b"\x28\x0f"
        type3[8:12] = b"\x55\x66\x77\x88"
        type3[16:24] = type2[16:24]
        type3[28:32] = session.reported_ipv4.packed
        stamp_type3(type3)
        self.assertIsNone(await self.server.handle_datagram(bytes(type3), self.endpoint))

    async def test_rejects_type3_wrong_ip(self):
        await self.login()
        session = self.server.sessions[self.endpoint]
        type1 = bytearray(40)
        type1[0] = 7
        type1[2:5] = b"\x28\x00\x0b"
        type1[5] = 1
        type1[6:8] = b"\x27\x0f"
        type1[8:12] = b"\x11\x22\x33\x44"
        type2 = await self.server.handle_datagram(bytes(type1), self.endpoint)
        type3 = bytearray(40)
        type3[0] = 7
        type3[1] = 1
        type3[2:5] = b"\x28\x00\x0b"
        type3[5] = 3
        type3[6:8] = type2[6:8]
        type3[8:12] = b"\x55\x66\x77\x88"
        type3[16:24] = type2[16:24]
        type3[28:32] = (HOST_IP + 1).packed
        stamp_type3(type3)
        self.assertIsNone(await self.server.handle_datagram(bytes(type3), self.endpoint))

    async def test_rejects_logout_with_wrong_auth_info(self):
        await self.login()
        logout = bytearray(80)
        logout[0:2] = b"\x06\x01"
        self.assertIsNone(await self.server.handle_datagram(bytes(logout), self.endpoint))

    async def test_logout_ack(self):
        await self.login()
        logout = bytearray(80)
        logout[0:2] = b"\x06\x01"
        logout[64:80] = self.server.sessions[self.endpoint].auth_info
        response = await self.server.handle_datagram(bytes(logout), self.endpoint)
        self.assertEqual(response, b"\x04\x00\x00\x00")
        self.assertNotIn(self.endpoint, self.server.sessions)
