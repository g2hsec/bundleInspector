"""Console encoding set-up shared by the command-line entry points."""

from __future__ import annotations

import sys


def force_utf8_console() -> None:
    """Make stdout/stderr use UTF-8 so non-ASCII findings, logs and help text never crash on a
    legacy console codec (e.g. cp949 on Korean Windows). Without this the tool would depend on
    the user exporting PYTHONIOENCODING. Safe no-op when a stream doesn't support
    reconfiguration."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass
