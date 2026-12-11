"""Construct the D520 engine shared by standalone and hosted runs."""
from .config import ConfigurationError
from .models import ApplicationConfig
from .official import OfficialServer
from .real import RealServer
from .scenarios import ActionKind, ScenarioError, ScenarioProgram
from .server import ServerCore
from .trace import TraceSink


def build_core(config: ApplicationConfig, scenario: ScenarioProgram,
               trace: TraceSink) -> ServerCore | RealServer:
    profile = config.server.wire_profile
    if profile == "legacy":
        return ServerCore(config, scenario, trace=trace)
    if profile not in ("official", "real"):
        raise ConfigurationError(f"unsupported wire profile: {profile}")
    if any(action.kind != ActionKind.NORMAL for sequence in scenario.actions.values()
           for action in sequence):
        raise ScenarioError(f"fault scenarios require the legacy wire profile (selected: {profile})")
    engine = OfficialServer if profile == "official" else RealServer
    return engine(config, scenario, trace=trace)
