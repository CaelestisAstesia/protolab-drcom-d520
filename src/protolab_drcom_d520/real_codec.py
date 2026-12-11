"""UDP encoding for the extended D520 mock profile."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address

REAL_CHALLENGE_RESPONSE_LEN = 76
REAL_LOGIN_SUCCESS_LEN = 45
REAL_KA1_RESPONSE_LEN = 72
REAL_KA2_MODULE_LEN = 272
REAL_KA2_RESPONSE_LEN = 40

REAL_MODULE_OFFSET = 32
REAL_MODULE_LEN = REAL_KA2_MODULE_LEN - REAL_MODULE_OFFSET
REAL_MODULE_VERSION = 732


class RealPacketError(ValueError):
    pass


@dataclass(frozen=True)
class RealLoginRequest:
    md5_a: bytes
    username: str
    md5_b: bytes
    reported_ipv4: IPv4Address
    auth_version: bytes
    layout: int
    password_extension: bool
    auth_ext_marker: bytes
    auth_ext_crc: bytes
    auth_ext_mac: bytes
    auth_ext_tail: bytes


@dataclass(frozen=True)
class RealKa1Request:
    digest: bytes
    session_material: bytes
    time_low: int


@dataclass(frozen=True)
class RealKa2Request:
    serial: int
    packet_type: int
    version: bytes
    session_material: bytes
    reported_ipv4: IPv4Address | None


def parse_login(packet: bytes) -> RealLoginRequest:
    if len(packet) < 314:
        raise RealPacketError("login header is truncated")
    if packet[:3] != b"\x03\x01\x00":
        raise RealPacketError("login packet header is invalid")
    raw_username = packet[20:56].partition(b"\0")[0]
    try:
        username = raw_username.decode("gbk", "strict")
    except UnicodeDecodeError as exc:
        raise RealPacketError("username is not strict GBK") from exc
    if packet[3] != 20 + len(raw_username):
        raise RealPacketError("login username length is inconsistent")
    # The password-bearing layout has a length-prefixed extension and a
    # four-byte alignment before the two-byte tail. It can also be 330 bytes.
    marker_offset = 314 + packet[313]
    aligned = (marker_offset + 14 + 3) & ~3
    password_extension = (packet[312] == 0 and packet[313] <= 32
                          and len(packet) == aligned + 2
                          and packet[marker_offset:marker_offset + 2] == b"\x02\x0c")
    if password_extension:
        auth_version = packet[310:312]
    elif len(packet) == 330:
        marker_offset = 312
        auth_version = packet[310:312]
    elif len(packet) == 350:
        marker_offset = 333
        auth_version = packet[331:333]
    else:
        raise RealPacketError("login extension length does not match its layout")
    marker = packet[marker_offset:marker_offset + 2]
    if marker != b"\x02\x0c":
        raise RealPacketError("login extension marker is not at the expected offset")
    return RealLoginRequest(
        md5_a=packet[4:20],
        username=username,
        md5_b=packet[64:80],
        reported_ipv4=IPv4Address(packet[81:85]),
        auth_version=auth_version,
        layout=len(packet),
        password_extension=password_extension,
        auth_ext_marker=marker,
        auth_ext_crc=packet[marker_offset + 2:marker_offset + 6],
        auth_ext_mac=packet[marker_offset + 8:marker_offset + 14],
        auth_ext_tail=packet[-2:],
    )


def parse_ka1(packet: bytes) -> RealKa1Request:
    if len(packet) != 42:
        raise RealPacketError("real KA1 packet must be 42 bytes")
    if packet[0] != 0xFF or packet[17:20] != b"\0" * 3:
        raise RealPacketError("real KA1 fixed fields are invalid")
    return RealKa1Request(
        digest=packet[1:17],
        session_material=packet[20:36],
        time_low=struct.unpack(">H", packet[36:38])[0],
    )


def parse_ka2(packet: bytes) -> RealKa2Request:
    if len(packet) != 40:
        raise RealPacketError("real KA2 packet must be 40 bytes")
    if packet[0] != 0x07 or packet[2:5] != b"\x28\x00\x0b":
        raise RealPacketError("real KA2 header is invalid")
    packet_type = packet[5]
    if packet_type not in (0, 1, 2, 3):
        raise RealPacketError("real KA2 packet type is unsupported")
    reported_ipv4 = None
    if packet_type == 3:
        reported_ipv4 = IPv4Address(packet[28:32])
    return RealKa2Request(
        serial=packet[1],
        packet_type=packet_type,
        version=packet[6:8],
        session_material=packet[8:12],
        reported_ipv4=reported_ipv4,
    )


def build_challenge_response(seq: int, time_low: int, salt: bytes,
                             host_ip: IPv4Address) -> bytes:
    if len(salt) != 4:
        raise ValueError("salt must contain four bytes")
    response = bytearray(REAL_CHALLENGE_RESPONSE_LEN)
    response[0] = 0x02
    response[1] = seq & 0xFF
    struct.pack_into("<H", response, 2, time_low & 0xFFFF)
    response[4:8] = salt
    response[8:14] = b"\x01\x00\x01\x00\xf3\x03"
    response[20:24] = host_ip.packed
    response[40:42] = b"\xdc\x02"
    return bytes(response)


def build_login_success(host_ip: IPv4Address, server_ip: IPv4Address,
                        traffic_kib: int = 0,
                        balance_ten_thousandths: int = 0) -> bytes:
    response = bytearray(REAL_LOGIN_SUCCESS_LEN)
    response[0] = 0x04
    response[3:5] = b"\x05\x00"
    struct.pack_into("<I", response, 9, traffic_kib & 0xFFFFFFFF)
    response[13:18] = b"\xff" * 5
    response[18:23] = b"\0" * 5
    response[23:27] = b"Drco"
    response[27:31] = server_ip.packed
    response[33:37] = host_ip.packed
    struct.pack_into("<I", response, 37, balance_ten_thousandths & 0xFFFFFFFF)
    response[41:45] = b"\x00\x03\x01\x00"
    return bytes(response)


def build_ka1_response(time_low: int, session_material: bytes,
                       host_ip: IPv4Address, server_ip: IPv4Address) -> bytes:
    if len(session_material) != 4:
        raise ValueError("session material must contain four bytes")
    response = bytearray(REAL_KA1_RESPONSE_LEN)
    response[0:6] = b"\x07\x01\x10\x00\x06\x00"
    struct.pack_into("<H", response, 6, time_low & 0xFFFF)
    response[8:12] = session_material
    response[12:16] = host_ip.packed
    response[28:30] = b"\xdc\x02"
    struct.pack_into("<I", response, 32, 60)
    response[52:] = b"\xff" * (REAL_KA1_RESPONSE_LEN - 52)
    return bytes(response)


def build_module_placeholder(version: int = REAL_MODULE_VERSION) -> bytes:
    module = bytearray(REAL_MODULE_LEN)
    module[0:2] = b"MZ"
    struct.pack_into("<I", module, 0x3C, 0x80)
    struct.pack_into("<H", module, 0x80, version & 0xFFFF)
    return bytes(module)


def build_ka2_module_response(session_material: bytes,
                              host_ip: IPv4Address,
                              module_version: int = REAL_MODULE_VERSION) -> bytes:
    if len(session_material) != 4:
        raise ValueError("session material must contain four bytes")
    response = bytearray(REAL_KA2_MODULE_LEN)
    response[0:8] = b"\x07\x00\x10\x01\x0b\x06\xdc\x02"
    response[8:12] = session_material
    response[28:30] = b"\xdc\x02"
    response[REAL_MODULE_OFFSET:] = build_module_placeholder(module_version)
    return bytes(response)


def build_ka2_response(serial: int, packet_type: int, session_material: bytes,
                       host_ip: IPv4Address | None = None) -> bytes:
    if len(session_material) != 4:
        raise ValueError("session material must contain four bytes")
    response = bytearray(REAL_KA2_RESPONSE_LEN)
    response[0:8] = bytes((0x07, serial & 0xFF, 0x28, 0x00, 0x0B,
                           packet_type & 0xFF, 0xDC, 0x02))
    response[8:12] = session_material
    response[16:20] = session_material
    if host_ip is not None:
        response[28:32] = host_ip.packed
    return bytes(response)
