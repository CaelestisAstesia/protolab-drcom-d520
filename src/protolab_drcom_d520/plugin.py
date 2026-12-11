"""Optional standalone host adapter, loaded only when selected via entry points."""
import asyncio
from contextvars import ContextVar
from pathlib import Path
from dataclasses import dataclass
from uuid import uuid4

from .config import load_application_config, require_fictional_credentials
from .scenarios import builtin_scenario, load_scenario
from .core import build_core
from .server import classify_operation


class Decisions:
    REAL_EVENTS = {
        "challenge_response", "login_success", "ka1_response",
        "ka2_bootstrap_response", "ka2_module_response", "ka2_module_ack", "ka2_online_response",
        "session_expired", "real_logout_synthetic_ack",
    }

    def __init__(self):
        self.current = ContextVar("decision", default=None)
        self.events = []
        self.drop_reason = None

    def begin(self):
        self.current.set(None)
        self.events = []
        self.drop_reason = None

    def emit(self, event, *, operation=None, endpoint=None, details=None):
        if event == "validation_decision" and details:
            self.current.set((details.get("outcome"), details.get("wire_error_code"),
                              details.get("drop_reason")))
            return
        if event == "datagram_dropped":
            self.drop_reason = (details or {}).get("reason")
            self.events.append(event)
            return
        if event in self.REAL_EVENTS or event.startswith("official_"):
            self.events.append(event)

    def describe(self, label):
        result = self.current.get()
        if result:
            decision = " ".join(str(value) for value in result if value is not None)
            return f"{label}: {decision}"
        if self.drop_reason:
            return f"{label}: dropped {self.drop_reason} (unverified)"
        if self.events:
            return f"{label}: observed {','.join(self.events)} (unverified)"
        return f"{label}: processed"


@dataclass
class Fixture:
    generation: str
    reply: bytes | None = None
    label: str = ""
    revision: int = 0
    pending: tuple | None = None
    timer: asyncio.Task | None = None


ORDERS = ("send", "before_send", "after_send", "after_observation")


class D520:
    capabilities = {
        "status": {"description": "返回本次模拟的会话数", "inputSchema": {"type": "object", "additionalProperties": False}},
        "keepalive_fixture": {
            "description": "Resend this session's latest ordinary KA1 response and optionally label the test context",
            "inputSchema": {"type": "object", "additionalProperties": False,
                            "required": ["generation", "revision", "order"],
                            "properties": {"generation": {"type": "string"}, "revision": {"type": "integer"},
                                           "order": {"enum": list(ORDERS)}, "label": {"type": "string", "maxLength": 128}}}},
        "drop_next_keepalive": {"description": "指定已登录回环对端的下一次保活静默丢弃",
                                "inputSchema": {"type": "object", "oneOf": [{"required": ["port"]}, {"required": ["generation"]}],
                                                "properties": {"port": {"type": "integer", "minimum": 1, "maximum": 65535},
                                               "generation": {"type": "string"}},
                                                "additionalProperties": False}},
    }

    def __init__(self, config, scenario):
        self.decisions = Decisions()
        self.core = build_core(config, scenario, self.decisions)
        self.drop = {}
        self.fixtures = {}
        self.lock = asyncio.Lock()

    async def start(self, services):
        self.services = services

    async def receive(self, packet):
        async with self.lock:
            return await self._receive(packet)

    async def _receive(self, packet):
        from protolab.sdk import Decision
        operation = classify_operation(packet.payload)
        label = operation.value if operation else "unknown"
        session = self.core.sessions.get(packet.peer)
        if session and self.core._is_expired(session.last_activity, self.core.config.server.session_ttl_seconds,
                                             self.core.clock()):
            self.drop.pop(packet.peer, None)
        if packet.peer in self.drop and label in ("ka1", "ka2"):
            origin = self.drop.pop(packet.peer)
            await self.services.emit("keepalive_rule_hit", {"ruleRequest": origin, "packet": packet.packet_id})
            return Decision(f"{label}: synthetic drop")
        self.decisions.begin()
        previous = self.core.sessions.get(packet.peer)
        reply = await self.core.handle_datagram(packet.payload, packet.peer, local_endpoint=packet.local)
        if self.decisions.events:
            event = ("official_profile_events" if self.core.config.server.wire_profile == "official"
                     else "real_profile_events")
            await self.services.emit(event, {
                "operation": label,
                "events": list(self.decisions.events),
                "drop_reason": self.decisions.drop_reason,
            })
        if label == "challenge" or packet.peer not in self.core.sessions:
            self.drop.pop(packet.peer, None)
        for peer in self.fixtures.keys() - self.core.sessions.keys():
            await self.retire(peer)
        if packet.peer in self.core.sessions and previous is not self.core.sessions[packet.peer]:
            await self.retire(packet.peer)
            self.fixtures[packet.peer] = Fixture(uuid4().hex)
        fixture = self.fixtures.get(packet.peer)
        if fixture and label == "ka1" and reply and reply[0] == 7:
            fixture.reply = reply
            if fixture.pending and packet.packet_id > fixture.pending[2]:
                value, origin, _ = fixture.pending
                await self.clear_wait(fixture, "observed", packet.packet_id)
                await self.mark(fixture, value, origin)
        description = self.decisions.describe(label)
        return Decision(description, reply, description)

    async def invoke(self, action, arguments):
        async with self.lock:
            return await self._invoke(action, arguments)

    async def _invoke(self, action, arguments):
        from protolab.sdk import current_request
        self.core._remove_expired_state(self.core.clock())
        for peer in self.fixtures.keys() - self.core.sessions.keys():
            await self.retire(peer)
        if action == "status" and not arguments:
            return {"sessions": len(self.core.sessions), "targets": [
                {"address": peer[0], "port": peer[1], "generation": f.generation, "revision": f.revision,
                 "label": f.label, "ready": f.reply is not None, "waiting": f.pending is not None}
                for peer, f in self.fixtures.items()]}
        if action == "keepalive_fixture":
            return await self.fixture_action(arguments, current_request.get())
        if action == "drop_next_keepalive":
            if set(arguments) == {"generation"}:
                targets = [peer for peer, fixture in self.fixtures.items()
                           if fixture.generation == arguments["generation"]]
            elif set(arguments) == {"port"} and type(arguments["port"]) is int:
                targets = [peer for peer in self.core.sessions if peer[1] == arguments["port"]]
            else:
                targets = []
            if len(targets) == 1:
                peer = targets[0]
                self.drop[peer] = current_request.get()
                await self.services.emit("keepalive_rule_armed", {"address": peer[0], "port": peer[1],
                                                                  "generation": self.fixtures[peer].generation})
                return {"armed": True}
        raise ValueError("invalid target or arguments")

    async def mark(self, fixture, value, origin):
        fixture.label = value
        fixture.revision += 1
        await self.services.emit("fixture_label", {"generation": fixture.generation, "revision": fixture.revision,
                                                  "ruleRequest": origin, "label": value})

    async def clear_wait(self, fixture, outcome, packet=None):
        _, origin, _ = fixture.pending
        fixture.pending = None
        if fixture.timer is not asyncio.current_task():
            fixture.timer.cancel()
        fixture.timer = None
        await self.services.emit("fixture_observation", {"generation": fixture.generation,
                                 "ruleRequest": origin, "outcome": outcome, "packet": packet})

    async def expire(self, fixture):
        await asyncio.sleep(2)
        async with self.lock:
            if fixture.pending:
                await self.clear_wait(fixture, "timeout")

    async def retire(self, peer):
        self.drop.pop(peer, None)
        fixture = self.fixtures.pop(peer, None)
        if fixture and fixture.pending:
            await self.clear_wait(fixture, "cancelled")

    async def fixture_action(self, args, origin):
        from protolab.sdk import DatagramSendError
        order = args.get("order")
        fields = {"generation", "revision", "order"}
        if order != "send":
            fields.add("label")
        label = args.get("label", "")
        if (set(args) != fields or order not in ORDERS or type(args["revision"]) is not int
                or not isinstance(label, str) or len(label) > 128):
            raise ValueError("invalid fixture action")
        for peer, fixture in self.fixtures.items():
            if fixture.generation == args["generation"]:
                break
        else:
            raise ValueError("expired generation")
        if fixture.pending or fixture.revision != args["revision"] or fixture.reply is None:
            raise ValueError("fixture unavailable")
        if order == "before_send":
            await self.mark(fixture, label, origin)
        try:
            sent = await self.services.send(peer, fixture.reply, "D520 fixture: repeat last accepted KA1 response")
        except DatagramSendError:
            await self.services.emit("fixture_send_failed", {"generation": fixture.generation,
                                     "revision": fixture.revision, "ruleRequest": origin})
            raise
        if order == "after_send":
            await self.mark(fixture, label, origin)
        elif order == "after_observation":
            fixture.pending = label, origin, sent["packet"]
            fixture.timer = self.services.spawn(self.expire(fixture))
        return {"packet": sent["packet"], "revision": fixture.revision, "waiting": bool(fixture.pending)}

    async def close(self):
        async with self.lock:
            for peer in list(self.fixtures):
                await self.retire(peer)
            self.drop.clear()


def create(options, directory):
    if "accounts" not in options or set(options) - {"accounts", "scenario", "scenario_file"}:
        raise ValueError("drcom-d520 requires accounts and accepts scenario or scenario_file")
    if "scenario" in options and "scenario_file" in options:
        raise ValueError("choose either scenario or scenario_file")
    config = load_application_config(Path(directory) / options["accounts"])
    require_fictional_credentials(config)
    if "scenario_file" in options:
        scenario = load_scenario(Path(directory) / options["scenario_file"])
    else:
        scenario = builtin_scenario(options.get("scenario", "normal"))
    return D520(config, scenario)
