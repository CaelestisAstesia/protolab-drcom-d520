"""Optional official-server behavior hooks.

The normal challenge/login/KA1/KA2/logout path lives in ``official.py``.
Auxiliary behavior (currently Type6 metadata) is a small feature object so a
profile can be composed without adding another flag branch to the main state
machine.
"""
from __future__ import annotations

from typing import Any, Protocol

from .official_codec import build_ka2_type6


class OfficialFeature(Protocol):
    """One optional official-profile behavior."""

    def on_type1(self, server: Any, session: Any, request: Any) -> bytes | None:
        """Return a response, or None to continue the normal Type2 path."""
        ...


class Type6MetadataFeature:
    """Answer the first KA2 Type1 with a Type6 metadata frame."""

    name = "type6-metadata"
    frame_length = 0x200

    def on_type1(self, server: Any, session: Any, request: Any) -> bytes | None:
        if session.official_metadata_sent:
            return None
        session.official_metadata_sent = True
        session.official_phase = "type6"
        return build_ka2_type6(
            request.serial, session.official_version, request.nonce,
            self.frame_length,
        )
