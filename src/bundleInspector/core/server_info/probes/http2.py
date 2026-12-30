"""The first frames of an HTTP/2 server: its settings, in the order it sends them."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from bundleInspector.core.server_info.probes.plan import NotApplicable

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import OriginProbe

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS, GOAWAY, WINDOW_UPDATE, ACK = 0x4, 0x7, 0x8, 0x1
MAX_FRAME = 16384  # this side never raised it
MAX_SETTINGS = 32
GRACE_SECONDS = 0.5  # a window update follows the settings at once, if at all


def h2_frame(kind: int, flags: int, payload: bytes = b"") -> bytes:
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + bytes(4) + payload


H2_OPEN = PREFACE + h2_frame(SETTINGS, 0)
H2_CLOSE = h2_frame(SETTINGS, ACK) + h2_frame(GOAWAY, 0, bytes(8))


@dataclass
class H2Greeting:
    settings: list[tuple[int, int]] | None = None  # in the order they were sent
    window_update: int | None = None  # the first one of the whole connection
    goaway: int | None = None
    error: str | None = None

    def text(self) -> str:
        listed = ",".join(f"{number}={value}" for number, value in self.settings or ())
        return listed if self.window_update is None else f"{listed};wu={self.window_update}"


def parse_h2(buffer: bytes) -> H2Greeting:
    """Reads complete frames only; what is still incomplete waits for the next read."""
    found, at = H2Greeting(), 0
    while at + 9 <= len(buffer):
        length = int.from_bytes(buffer[at:at + 3], "big")
        kind, flags = buffer[at + 3], buffer[at + 4]
        stream = int.from_bytes(buffer[at + 5:at + 9], "big") & 0x7FFFFFFF
        if length > MAX_FRAME:
            found.error = "frame-size"
            return found
        if at + 9 + length > len(buffer):
            break
        payload = buffer[at + 9:at + 9 + length]
        at += 9 + length
        if found.settings is None and (kind != SETTINGS or flags & ACK or stream or length % 6):
            found.error = "not-http2"  # the first frame has to be the settings
            return found
        if kind == SETTINGS and not flags & ACK and found.settings is None:
            found.settings = [
                struct.unpack(">HI", payload[i:i + 6]) for i in range(0, min(length, 6 * MAX_SETTINGS), 6)]
        elif kind == WINDOW_UPDATE and stream == 0 and length == 4 and found.window_update is None:
            found.window_update = int.from_bytes(payload, "big") & 0x7FFFFFFF
        elif kind == GOAWAY and length >= 8 and found.goaway is None:
            found.goaway = int.from_bytes(payload[4:8], "big")
    return found


def h2_wait(buffer: bytes) -> float | None:
    found = parse_h2(buffer)
    if found.error or found.goaway is not None or found.window_update is not None:
        return 0
    return GRACE_SECONDS if found.settings is not None else None


async def greeting(probe: OriginProbe) -> bool:
    if probe.scheme != "https" or probe.offers_h2() is False:
        raise NotApplicable
    url = probe.url(probe.random_path())
    buffer, end = await probe.send_bytes(
        url, H2_OPEN, h2_wait, tls=True, farewell=H2_CLOSE, protocols=("h2",), chosen="h2")
    found = parse_h2(buffer) if buffer else H2Greeting(error="no-reply")
    if found.settings is not None:
        probe.add(probe.bare(url), "h2_settings", found.text())
    return end not in {"connect", "timeout"} or bool(buffer)
