"""Serve the WP-G fixture application for a manual scan.

    python -m tests.fixtures.wpg_spa_site <host> <port> [--no-history-fallback]

Every request is written to stderr as ``REQ <METHOD> <path> <status>``; a request that could
change state is additionally flagged ``STATE-CHANGE`` so a scan log shows at a glance that none
arrived.
"""

from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.fixtures.wpg_spa_site import SiteLog, respond


def main(arguments: list[str]) -> int:
    if len(arguments) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    host, port = arguments[0], int(arguments[1])
    history_fallback = "--no-history-fallback" not in arguments[2:]
    log = SiteLog()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            status, headers, body = respond(
                self.command, self.path, log, history_fallback=history_fallback
            )
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            flag = "" if self.command in {"GET", "HEAD", "OPTIONS"} else " STATE-CHANGE"
            sys.stderr.write(f"REQ {self.command} {self.path} {status}{flag}\n")
            sys.stderr.flush()

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _answer

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = ThreadingHTTPServer((host, port), Handler)
    sys.stderr.write(f"READY http://{host}:{port}/\n")
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
