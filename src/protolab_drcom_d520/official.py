"""Local D520 mock that models typed KA2 messages and a logout acknowledgement."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address

from .codec import md5_a, md5_b
from .models import ApplicationConfig, Operation
from .official_features import OfficialFeature, Type6MetadataFeature
from .official_codec import (
    OFFICIAL_LOGOUT_ACK,
    build_challenge_response,
    build_ka1_response,
    build_ka2_type2,
    build_ka2_type4,
    build_login_success,
    parse_ka1,
    parse_ka2,
    parse_login,
)
from .real import RealChallenge, RealServer, RealSession
from .real_codec import RealPacketError
from .scenarios import ScenarioProgram
from .trace import TraceSink


@dataclass(slots=True)
class OfficialSession(RealSession):
    auth_info: bytes = b""
    official_phase: str = "ka1"
    official_nonce: bytes = b""
    official_challenge: bytes = b""
    official_version: int = 0
    official_serial: int = 0
    official_metadata_sent: bool = False


class OfficialServer(RealServer):
    """Mock for the official-named profile."""

    def __init__(self, config: ApplicationConfig, scenario: ScenarioProgram, *,
                 clock: Callable[[], float] | None = None,
                 random_bytes: Callable[[int], bytes] | None = None,
                 trace: TraceSink | None = None,
                 features: tuple[OfficialFeature, ...] | None = None):
        kwargs = {}
        if clock is not None:
            kwargs["clock"] = clock
        if random_bytes is not None:
            kwargs["random_bytes"] = random_bytes
        if trace is not None:
            kwargs["trace"] = trace
        super().__init__(config, scenario, **kwargs)
        if features is None:
            features = ((Type6MetadataFeature(),)
                        if config.server.official_metadata else ())
        self.features = features

    def _challenge(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        if len(data) != 20 or data[0] != 0x01 or data[4] != 0x32:
            return self._drop("official_challenge_parse_failed", endpoint, data,
                              operation=Operation.CHALLENGE)
        seq = data[1]
        time_low = int.from_bytes(data[2:4], "little")
        try:
            source_ip = IPv4Address(endpoint[0])
        except ValueError:
            return self._drop("official_challenge_source_ip_invalid", endpoint, data,
                              operation=Operation.CHALLENGE)
        salt = self.random_bytes(4)
        if len(salt) != 4:
            raise ValueError("random_bytes must return four bytes")
        # Prefer the advertised address when the fixture specifies one.
        host_ip = self.config.server.server_ipv4 or source_ip
        self.challenges[endpoint] = RealChallenge(salt=salt, issued_at=now)
        response = build_challenge_response(seq, time_low, salt, host_ip)
        self._trace("official_challenge_response", operation=Operation.CHALLENGE,
                    endpoint=endpoint, salt=salt, source_ip=source_ip,
                    host_ip=host_ip, response=response)
        return response

    def _login(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        try:
            request = parse_login(data)
        except RealPacketError as exc:
            return self._drop("official_login_parse_failed", endpoint, data,
                              operation=Operation.LOGIN, parse_error=str(exc))
        if not request.password_extension or request.auth_version != b"\x32\x00":
            return self._drop("official_login_auth_version_mismatch", endpoint, data,
                              operation=Operation.LOGIN, auth_version=request.auth_version.hex())
        challenge = self.challenges.get(endpoint)
        if challenge is None:
            return self._drop("official_login_challenge_missing", endpoint, data,
                              operation=Operation.LOGIN)
        account = self.config.accounts.get(request.username)
        if account is None or not account.enabled:
            self.metrics.logins_rejected += 1
            return self._drop("official_login_account_rejected", endpoint, data,
                              operation=Operation.LOGIN, username=request.username)
        if now - challenge.issued_at > self.config.server.challenge_ttl_seconds:
            return self._drop("official_login_challenge_expired", endpoint, data,
                              operation=Operation.LOGIN)
        if account.frozen or account.balance_cents <= 0:
            self.metrics.logins_rejected += 1
            return self._drop("official_login_account_blocked", endpoint, data,
                              operation=Operation.LOGIN)
        if self.config.server.strict:
            expected_a = md5_a(challenge.salt, account.password)
            expected_b = md5_b(challenge.salt, account.password)
            if request.md5_a != expected_a or request.md5_b != expected_b:
                self.metrics.logins_rejected += 1
                return self._drop("official_login_strict_digest_mismatch", endpoint, data,
                                  operation=Operation.LOGIN, username=request.username)

        auth_info = self.random_bytes(16)
        if len(auth_info) != 16:
            raise ValueError("random_bytes must return sixteen bytes")
        session = OfficialSession(
            endpoint=endpoint,
            username=request.username,
            login_salt=challenge.salt,
            reported_ipv4=request.reported_ipv4,
            session_material=auth_info[:4],
            auth_version=request.auth_version,
            layout=request.layout,
            phase="official_ka1",
            last_activity=now,
            traffic_kib=self.config.server.initial_month_traffic_kib,
            balance_ten_thousandths=account.balance_cents * 100,
            auth_info=auth_info,
            official_phase="ka1",
            official_version=self._official_version(),
        )
        self.sessions[endpoint] = session
        self.challenges.pop(endpoint, None)
        self.metrics.logins_succeeded += 1
        response = build_login_success(auth_info)
        self._trace("official_login_success", operation=Operation.LOGIN,
                    endpoint=endpoint, username=request.username,
                    layout=request.layout, auth_version=request.auth_version,
                    response=response)
        return response

    def _ka1(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        session = self.sessions.get(endpoint)
        if session is None:
            return self._drop("official_ka1_session_missing", endpoint, data,
                              operation=Operation.KA1)
        try:
            request = parse_ka1(data)
        except RealPacketError as exc:
            return self._drop("official_ka1_parse_failed", endpoint, data,
                              operation=Operation.KA1, parse_error=str(exc))
        if request.auth_info != session.auth_info:
            return self._drop("official_ka1_auth_info_mismatch", endpoint, data,
                              operation=Operation.KA1)
        session.last_activity = now
        self.metrics.keepalives_accepted += 1
        response = build_ka1_response()
        self._trace("official_ka1_response", operation=Operation.KA1,
                    endpoint=endpoint, response=response)
        return response

    def _ka2(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        session = self.sessions.get(endpoint)
        if session is None:
            return self._drop("official_ka2_session_missing", endpoint, data,
                              operation=Operation.KA2)
        try:
            request = parse_ka2(data)
        except RealPacketError as exc:
            return self._drop("official_ka2_parse_failed", endpoint, data,
                              operation=Operation.KA2, parse_error=str(exc))
        if request.packet_type == 6:
            return self._drop("official_ka2_type6_unsupported", endpoint, data,
                              operation=Operation.KA2)
        if request.packet_type == 1:
            challenge = self.random_bytes(8)
            if len(challenge) != 8:
                raise ValueError("random_bytes must return eight bytes")
            session.official_nonce = request.nonce
            session.official_challenge = challenge
            if session.module_rounds != 10:
                session.official_version = request.version or self._official_version()
            session.official_serial = request.serial
            for feature in self.features:
                response = feature.on_type1(self, session, request)
                if response is not None:
                    self._trace("official_feature_response", operation=Operation.KA2,
                                endpoint=endpoint, feature=feature.name,
                                response=response)
                    return response
            session.official_phase = "type3"
            response = build_ka2_type2(request.serial, session.official_version,
                                       request.nonce, challenge)
            self._trace("official_ka2_type2_response", operation=Operation.KA2,
                        endpoint=endpoint, response=response)
            return response

        if request.packet_type == 3:
            if session.official_phase not in ("type3", "type6") or request.serial != (session.official_serial + 1) & 0xFF:
                return self._drop("official_ka2_type3_state_mismatch", endpoint, data,
                                  operation=Operation.KA2)
            if session.official_phase == "type3" and request.challenge != session.official_challenge:
                return self._drop("official_ka2_type3_challenge_mismatch", endpoint, data,
                                  operation=Operation.KA2)
            if request.version != session.official_version:
                return self._drop("official_ka2_type3_version_mismatch", endpoint, data,
                                  operation=Operation.KA2)
            if session.official_phase == "type3" and request.reported_ipv4 != session.reported_ipv4:
                return self._drop("official_ka2_type3_ip_mismatch", endpoint, data,
                                  operation=Operation.KA2)
            # Fresh Type3 nonces are accepted; Type4 echoes the Type3 nonce.
            session.official_nonce = request.nonce
            session.official_serial = request.serial
            session.module_rounds = session.module_rounds % 10 + 1
            session.official_phase = "online"
            session.last_activity = now
            self.metrics.keepalives_accepted += 1
            response = build_ka2_type4(request.serial, session.official_version,
                                       request.nonce)
            self._trace("official_ka2_type4_response", operation=Operation.KA2,
                        endpoint=endpoint, response=response)
            return response

        return self._drop("official_ka2_type_unsupported", endpoint, data,
                          operation=Operation.KA2)

    def _logout(self, data: bytes, endpoint: tuple[str, int], now: float) -> bytes | None:
        if len(data) != 80 or data[:2] != b"\x06\x01":
            return self._drop("official_logout_parse_failed", endpoint, data,
                              operation=Operation.LOGOUT)
        session = self.sessions.get(endpoint)
        if session is None:
            return self._drop("official_logout_session_missing", endpoint, data,
                              operation=Operation.LOGOUT)
        if data[64:80] != session.auth_info:
            return self._drop("official_logout_auth_info_mismatch", endpoint, data,
                              operation=Operation.LOGOUT)
        self.sessions.pop(endpoint, None)
        self._trace("official_logout_ack", operation=Operation.LOGOUT,
                    endpoint=endpoint, response=OFFICIAL_LOGOUT_ACK)
        return OFFICIAL_LOGOUT_ACK

    def _official_version(self) -> int:
        configured = self.config.server.module_version
        return configured if configured != 732 else 0x270F
