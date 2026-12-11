"""Local D520 mock with an extended login and a synthetic module exchange."""
from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Any

from . import official_codec
from .codec import PacketFormatError, md5_a, md5_b, parse_logout_request
from .models import ApplicationConfig, Operation, ServerMetrics
from .real_codec import (
    RealPacketError,
    build_challenge_response,
    build_ka1_response,
    build_ka2_module_response,
    build_ka2_response,
    build_login_success,
    parse_ka1,
    parse_ka2,
    parse_login,
)
from .scenarios import ScenarioProgram
from .server import classify_operation
from .trace import NullTraceSink, TraceSink


@dataclass(slots=True)
class RealChallenge:
    salt: bytes
    issued_at: float


@dataclass(slots=True)
class RealSession:
    endpoint: tuple[str, int]
    username: str
    login_salt: bytes
    reported_ipv4: IPv4Address
    session_material: bytes
    auth_version: bytes
    layout: int
    phase: str = "bootstrap_ka1"
    module_auth_info: bytes | None = None
    module_challenge: bytes | None = None
    module_serial: int = 0
    module_version: int = 0
    module_rounds: int = 0
    module_sent: bool = False
    module_acks: int = 0
    last_activity: float = 0.0
    traffic_kib: int = 0
    balance_ten_thousandths: int = 0


class RealServer:
    """Model an extended login format and synthetic module exchange."""

    def __init__(self, config: ApplicationConfig, scenario: ScenarioProgram,
                 *, clock: Callable[[], float] = time.monotonic,
                 random_bytes: Callable[[int], bytes] = secrets.token_bytes,
                 trace: TraceSink | None = None):
        self.config = config
        self.scenario = scenario
        self.clock = clock
        self.random_bytes = random_bytes
        self.trace = trace if trace is not None else NullTraceSink()
        self.challenges: dict[tuple[str, int], RealChallenge] = {}
        self.sessions: dict[tuple[str, int], RealSession] = {}
        self.secret = config.server.server_secret or random_bytes(32)
        self.metrics = ServerMetrics()
        self._state_lock = asyncio.Lock()

    async def handle_datagram(
        self,
        data: bytes,
        endpoint: tuple[str, int],
        *,
        local_endpoint: tuple[str, int] | None = None,
    ) -> bytes | None:
        operation = classify_operation(data)
        async with self._state_lock:
            self.metrics.datagrams_received += 1
            self._trace("datagram_received", operation=operation, endpoint=endpoint,
                        packet=data, length=len(data))
            if operation is None:
                return self._drop("unknown_operation", endpoint, data)

            now = self.clock()
            self._remove_expired_state(now, operation=operation)
            if operation is Operation.CHALLENGE:
                return self._challenge(data, endpoint, now)
            if operation is Operation.LOGIN:
                return self._login(data, endpoint, now)
            if operation is Operation.KA1:
                return self._ka1(data, endpoint, now)
            if operation is Operation.KA2:
                return self._ka2(data, endpoint, now)
            if operation is Operation.LOGOUT:
                return self._logout(data, endpoint, now)
            return self._drop("operation_not_handled", endpoint, data,
                              operation=operation)

    def _challenge(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        if len(data) < 20 or data[0] != 0x01:
            return self._drop("challenge_parse_failed", endpoint, data,
                              operation=Operation.CHALLENGE)
        seq = data[1]
        time_low = int.from_bytes(data[2:4], "little")
        try:
            source_ip = IPv4Address(endpoint[0])
        except ValueError:
            return self._drop("challenge_source_ip_invalid", endpoint, data,
                              operation=Operation.CHALLENGE)
        salt = self.random_bytes(4)
        if len(salt) != 4:
            raise ValueError("random_bytes must return four bytes")
        self.challenges[endpoint] = RealChallenge(salt=salt, issued_at=now)
        response = build_challenge_response(seq, time_low, salt, source_ip)
        self._trace("challenge_response", operation=Operation.CHALLENGE,
                    endpoint=endpoint, salt=salt, source_ip=source_ip,
                    response=response)
        return response

    def _login(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        try:
            request = parse_login(data)
        except RealPacketError as exc:
            return self._drop("login_parse_failed", endpoint, data,
                              operation=Operation.LOGIN, parse_error=str(exc))
        challenge = self.challenges.get(endpoint)
        if challenge is None:
            return self._drop("login_challenge_missing", endpoint, data,
                              operation=Operation.LOGIN)
        account = self.config.accounts.get(request.username)
        if account is None or not account.enabled:
            self.metrics.logins_rejected += 1
            return self._drop("login_account_rejected", endpoint, data,
                              operation=Operation.LOGIN, username=request.username)
        if now - challenge.issued_at > self.config.server.challenge_ttl_seconds:
            return self._drop("login_challenge_expired", endpoint, data,
                              operation=Operation.LOGIN)
        if account.frozen or account.balance_cents <= 0:
            self.metrics.logins_rejected += 1
            return self._drop("login_account_blocked", endpoint, data,
                              operation=Operation.LOGIN)
        if account.require_dhcp:
            # This profile checks the reported address when DHCP is required.
            if request.reported_ipv4.is_unspecified:
                return self._drop("login_dhcp_required", endpoint, data,
                                  operation=Operation.LOGIN)
        if self.config.server.strict:
            expected_a = md5_a(challenge.salt, account.password)
            expected_b = md5_b(challenge.salt, account.password)
            if request.md5_a != expected_a or request.md5_b != expected_b:
                self.metrics.logins_rejected += 1
                self._trace("strict_digest_rejected", operation=Operation.LOGIN,
                            endpoint=endpoint, username=request.username,
                            received_a=request.md5_a, expected_a=expected_a,
                            received_b=request.md5_b, expected_b=expected_b)
                return self._drop("login_strict_digest_mismatch", endpoint, data,
                                  operation=Operation.LOGIN)

        session_material = self.random_bytes(4)
        if len(session_material) != 4:
            raise ValueError("random_bytes must return four bytes")
        server_ip = self.config.server.server_ipv4 or IPv4Address("192.0.2.1")
        session = RealSession(
            endpoint=endpoint,
            username=request.username,
            login_salt=challenge.salt,
            reported_ipv4=request.reported_ipv4,
            session_material=session_material,
            auth_version=request.auth_version,
            layout=request.layout,
            last_activity=now,
            traffic_kib=self.config.server.initial_month_traffic_kib,
            balance_ten_thousandths=account.balance_cents * 100,
        )
        self.sessions[endpoint] = session
        self.challenges.pop(endpoint, None)
        self.metrics.logins_succeeded += 1
        response = build_login_success(session.reported_ipv4, server_ip,
                                       traffic_kib=session.traffic_kib,
                                       balance_ten_thousandths=session.balance_ten_thousandths)
        if request.password_extension:
            session.module_auth_info = response[23:39]
        self._trace("login_success", operation=Operation.LOGIN, endpoint=endpoint,
                    username=request.username, layout=request.layout,
                    auth_version=request.auth_version, host_ip=request.reported_ipv4,
                    server_ip=server_ip, session_material=session_material,
                    response=response)
        return response

    def _ka1(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        session = self.sessions.get(endpoint)
        if session is None:
            return self._drop("ka1_session_missing", endpoint, data,
                              operation=Operation.KA1)
        try:
            if session.module_auth_info is None:
                parse_ka1(data)
            else:
                ping = official_codec.parse_ka1(data)
                if ping.auth_info != session.module_auth_info:
                    raise RealPacketError("KA1 auth info does not match the session")
                if self.config.server.strict and ping.digest != md5_a(
                        session.login_salt, self.config.accounts[session.username].password):
                    raise RealPacketError("KA1 digest does not match the session")
        except RealPacketError as exc:
            return self._drop("ka1_parse_failed", endpoint, data,
                              operation=Operation.KA1, parse_error=str(exc))
        session.last_activity = now
        self.metrics.keepalives_accepted += 1
        server_ip = self.config.server.server_ipv4 or IPv4Address("192.0.2.1")
        response = build_ka1_response(
            int(now) & 0xFFFF, session.session_material,
            session.reported_ipv4, server_ip)
        if session.phase == "bootstrap_ka1":
            session.phase = "bootstrap_ka2"
        self._trace("ka1_response", operation=Operation.KA1, endpoint=endpoint,
                    phase=session.phase, response=response)
        return response

    def _ka2(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        session = self.sessions.get(endpoint)
        if session is None:
            return self._drop("ka2_session_missing", endpoint, data,
                              operation=Operation.KA2)
        try:
            if session.module_auth_info is not None:
                return self._module_exchange(data, session, now)
            request = parse_ka2(data)
        except RealPacketError as exc:
            return self._drop("ka2_parse_failed", endpoint, data,
                              operation=Operation.KA2, parse_error=str(exc))
        session.last_activity = now
        self.metrics.keepalives_accepted += 1
        if session.phase == "bootstrap_ka2" and not session.module_sent:
            response = build_ka2_module_response(
                session.session_material, session.reported_ipv4,
                self.config.server.module_version)
            session.module_sent = True
            session.phase = "module"
            session.module_acks = 0
            self._trace("ka2_module_response", operation=Operation.KA2,
                        endpoint=endpoint, response=response)
            return response
        if session.phase == "module":
            session.module_acks += 1
            if session.module_acks >= 2:
                session.phase = "online"
            response = build_ka2_response(
                request.serial, request.packet_type, session.session_material,
                session.reported_ipv4 if request.packet_type == 3 else None)
            self._trace("ka2_module_ack", operation=Operation.KA2,
                        endpoint=endpoint, module_acks=session.module_acks,
                        phase=session.phase, response=response)
            return response
        response = build_ka2_response(
            request.serial, request.packet_type, session.session_material,
            session.reported_ipv4 if request.packet_type == 3 else None)
        session.traffic_kib += 1
        self._trace("ka2_online_response", operation=Operation.KA2,
                    endpoint=endpoint, phase=session.phase, response=response)
        return response

    def _module_exchange(self, data: bytes, session: RealSession, now: float) -> bytes:
        """Synthetic Type2/4 replies for the password-extension client."""
        req = official_codec.parse_ka2(data)
        if session.phase == "bootstrap_ka1":
            raise RealPacketError("module exchange before KA1")
        if req.packet_type == 1 and req.version:
            challenge = self.random_bytes(8)
            response = official_codec.build_ka2_type2(req.serial, req.version, req.nonce, challenge)
            session.module_challenge = challenge
            session.module_serial = req.serial
            if session.module_rounds != 10:
                session.module_version = req.version
        elif req.packet_type == 3:
            if (session.module_challenge is None or req.challenge != session.module_challenge
                    or req.serial != (session.module_serial + 1) % 256
                    or req.reported_ipv4 != session.reported_ipv4):
                raise RealPacketError("module response does not match pending challenge")
            # The client can use a one-packet version probe after ten rounds.
            if req.version != session.module_version:
                raise RealPacketError("module response version mismatch")
            response = official_codec.build_ka2_type4(req.serial, req.version, req.nonce)
            session.module_rounds = session.module_rounds % 10 + 1
            session.module_challenge = None
        else:
            raise RealPacketError("unsupported module request")
        event = "ka2_online_response" if session.phase == "online" else "ka2_bootstrap_response"
        if req.packet_type == 3:
            session.phase = "online"
        session.last_activity = now
        self.metrics.keepalives_accepted += 1
        self._trace(event, operation=Operation.KA2, endpoint=session.endpoint, response=response)
        return response

    def _logout(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        operation = Operation.LOGOUT
        session = self.sessions.get(endpoint)
        if session is None:
            return self._drop("real_logout_session_missing", endpoint, data,
                              operation=operation)
        if session.module_auth_info is None:
            return self._drop("real_logout_unverified", endpoint, data,
                              operation=operation)
        try:
            request = parse_logout_request(data)
        except PacketFormatError:
            return self._drop("real_logout_parse_failed", endpoint, data,
                              operation=operation)
        if request.username != session.username or request.auth_info != session.module_auth_info:
            return self._drop("real_logout_session_mismatch", endpoint, data,
                              operation=operation)
        if self.config.server.strict:
            account = self.config.accounts[session.username]
            password = account.password.encode("gbk")
            challenge = self.challenges.get(endpoint)
            salts = (session.login_salt, challenge.salt) if challenge else (session.login_salt,)
            if not any(request.md5_a == hashlib.md5(b"\x06\x01" + salt + password).digest()
                       for salt in salts):
                return self._drop("real_logout_strict_digest_mismatch", endpoint, data,
                                  operation=operation)

        # Pad the mock acknowledgement with zeros.
        response = b"\x04" + bytes(24)
        del self.sessions[endpoint]
        self.challenges.pop(endpoint, None)
        self._trace("real_logout_synthetic_ack", operation=operation,
                    endpoint=endpoint, response=response)
        return response

    def _remove_expired_state(self, now: float, *,
                              operation: Operation | None = None) -> None:
        for endpoint, challenge in tuple(self.challenges.items()):
            if now - challenge.issued_at > self.config.server.challenge_ttl_seconds:
                del self.challenges[endpoint]
        for endpoint, session in tuple(self.sessions.items()):
            if now - session.last_activity > self.config.server.session_ttl_seconds:
                del self.sessions[endpoint]
                self._trace("session_expired", operation=operation,
                            endpoint=endpoint)

    @staticmethod
    def _is_expired(timestamp: float, ttl: float, now: float) -> bool:
        return now - timestamp > ttl

    def state_snapshot(self) -> dict[str, Any]:
        return {
            "sessions": {f"{e[0]}:{e[1]}": s for e, s in self.sessions.items()},
            "challenges": {f"{e[0]}:{e[1]}": c for e, c in self.challenges.items()},
            "metrics": self.metrics,
        }

    def _trace(self, event: str, *, operation: Operation | None = None,
               endpoint: tuple[str, int] | None = None, **details: Any) -> None:
        self.trace.emit(event,
                        operation=operation.value if operation is not None else None,
                        endpoint=endpoint, details=details)

    def _drop(self, reason: str, endpoint: tuple[str, int], data: bytes, *,
              operation: Operation | None = None, **details: Any) -> None:
        self.metrics.datagrams_dropped += 1
        self._trace("datagram_dropped", operation=operation, endpoint=endpoint,
                    reason=reason, packet=data, **details)
        return None
