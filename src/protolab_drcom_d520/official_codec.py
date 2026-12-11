"""UDP encoding for the official-named D520 mock profile."""
from __future__ import annotations

import operator
import struct
from dataclasses import dataclass
from functools import reduce
from ipaddress import IPv4Address

from .real_codec import RealPacketError, parse_login

OFFICIAL_CHALLENGE_RESPONSE_LEN = 44
OFFICIAL_LOGIN_SUCCESS_LEN = 64
OFFICIAL_KA1_REQUEST_LEN = 38
OFFICIAL_KA1_RESPONSE_LEN = 20
OFFICIAL_KA2_LEN = 40
OFFICIAL_LOGOUT_ACK = b"\x04\x00\x00\x00"


@dataclass(frozen=True)
class OfficialKa1Request:
    digest: bytes
    auth_info: bytes
    time_low: int


@dataclass(frozen=True)
class OfficialKa2Request:
    serial: int
    packet_type: int
    version: int
    nonce: bytes
    challenge: bytes
    reported_ipv4: IPv4Address | None


def parse_ka1(packet: bytes) -> OfficialKa1Request:
    if len(packet) != OFFICIAL_KA1_REQUEST_LEN:
        raise RealPacketError("official KA1 packet must be 38 bytes")
    if packet[0] != 0xFF or packet[17:20] != b"\x00" * 3:
        raise RealPacketError("official KA1 fixed fields are invalid")
    return OfficialKa1Request(
        digest=packet[1:17],
        auth_info=packet[20:36],
        time_low=struct.unpack("<H", packet[36:38])[0],
    )


def parse_ka2(packet: bytes) -> OfficialKa2Request:
    if len(packet) != OFFICIAL_KA2_LEN:
        raise RealPacketError("official KA2 packet must be 40 bytes")
    if packet[0] != 0x07 or packet[2:5] != b"\x28\x00\x0b":
        raise RealPacketError("official KA2 header is invalid")
    packet_type = packet[5]
    if packet_type not in (1, 3, 6):
        raise RealPacketError("official KA2 packet type is unsupported")
    if packet_type == 3:
        words = struct.unpack("<20H", packet[:24] + bytes(4) + packet[28:])
        if int.from_bytes(packet[24:28], "little") != reduce(operator.xor, words) * 711:
            raise RealPacketError("module response checksum mismatch")
    reported_ipv4 = IPv4Address(packet[28:32]) if packet_type == 3 else None
    return OfficialKa2Request(
        serial=packet[1],
        packet_type=packet_type,
        version=struct.unpack("<H", packet[6:8])[0],
        nonce=packet[8:12],
        challenge=packet[16:24],
        reported_ipv4=reported_ipv4,
    )


def build_challenge_response(seq: int, time_low: int, salt: bytes,
                             host_ip: IPv4Address) -> bytes:
    if len(salt) != 4:
        raise ValueError("salt must contain four bytes")
    response = bytearray(OFFICIAL_CHALLENGE_RESPONSE_LEN)
    response[0] = 0x02
    response[1] = seq & 0xFF
    struct.pack_into("<H", response, 2, time_low & 0xFFFF)
    response[4:8] = salt
    response[8:14] = b"\x2c\x00\x2c\x00\xdc\x02"
    response[20:24] = host_ip.packed
    return bytes(response)


def build_login_success(auth_info: bytes) -> bytes:
    if len(auth_info) != 16:
        raise ValueError("auth info must contain sixteen bytes")
    response = bytearray(OFFICIAL_LOGIN_SUCCESS_LEN)
    response[0] = 0x04
    response[8:12] = b"\x00\x80\x37\x00"
    response[12:16] = b"\x00\x10\x27\x00"
    response[23:39] = auth_info
    return bytes(response)


def build_ka1_response() -> bytes:
    return bytes((0x07,)) + b"\x00" * 19


def build_ka2_type2(serial: int, version: int, nonce: bytes,
                    challenge: bytes) -> bytes:
    if len(nonce) != 4 or len(challenge) != 8:
        raise ValueError("nonce/challenge length is invalid")
    response = bytearray(OFFICIAL_KA2_LEN)
    response[0] = 0x07
    response[1] = serial & 0xFF
    response[2:5] = b"\x28\x00\x0b"
    response[5] = 0x02
    struct.pack_into("<H", response, 6, version & 0xFFFF)
    response[8:12] = nonce
    response[16:24] = challenge
    return bytes(response)


def build_ka2_type6(serial: int, version: int, nonce: bytes,
                    frame_length: int) -> bytes:
    if len(nonce) != 4 or frame_length <= 0 or frame_length > 0x40000:
        raise ValueError("Type6 metadata is invalid")
    response = bytearray(OFFICIAL_KA2_LEN)
    response[0] = 0x07
    response[1] = serial & 0xFF
    response[2:5] = b"\x28\x00\x0b"
    response[5] = 0x06
    struct.pack_into("<H", response, 6, version & 0xFFFF)
    response[8:12] = nonce
    struct.pack_into("<I", response, 16, frame_length)
    return bytes(response)


def build_ka2_type4(serial: int, version: int, nonce: bytes) -> bytes:
    if len(nonce) != 4:
        raise ValueError("nonce length is invalid")
    response = bytearray(OFFICIAL_KA2_LEN)
    response[0] = 0x07
    response[1] = serial & 0xFF
    response[2:5] = b"\x28\x00\x0b"
    response[5] = 0x04
    struct.pack_into("<H", response, 6, version & 0xFFFF)
    response[8:12] = nonce
    return bytes(response)


__all__ = [
    "OFFICIAL_CHALLENGE_RESPONSE_LEN",
    "OFFICIAL_LOGIN_SUCCESS_LEN",
    "OFFICIAL_KA1_REQUEST_LEN",
    "OFFICIAL_KA1_RESPONSE_LEN",
    "OFFICIAL_KA2_LEN",
    "OFFICIAL_LOGOUT_ACK",
    "OfficialKa1Request",
    "OfficialKa2Request",
    "parse_ka1",
    "parse_ka2",
    "parse_login",
    "build_challenge_response",
    "build_login_success",
    "build_ka1_response",
    "build_ka2_type2",
    "build_ka2_type4",
    "build_ka2_type6",
]
