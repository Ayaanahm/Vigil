"""A small dashboard server on the standard library. With follow=True it keeps reading the log as it grows."""
from __future__ import annotations

import json
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path

from .detect import Engine
from .parsers import JsonParser, SshParser, sniff
from .report import state


class Watcher:
    """Feeds a log file into an Engine, then keeps reading new lines if asked."""

    def __init__(self, path: str, engine: Engine, fmt: str = "auto", year=None, tz=None, follow: bool = False):
        self.path, self.engine, self.follow = path, engine, follow
        self.lock = threading.Lock()
        self._fh = open(path, encoding="utf-8", errors="replace")  # noqa: SIM115 - kept open to follow the file
        first = self._fh.readline()
        self._fh.seek(0)
        fmt = sniff(first) if fmt == "auto" else fmt
        kw = {"tz": tz} if tz else {}
        self.parser = JsonParser(**kw) if fmt == "json" else SshParser(year, **kw)
        self.lineno = 0
        self._pending: list = []
        self.read_available(sort=True)

    def read_available(self, sort: bool = False) -> int:
        new = []
        while True:
            pos = self._fh.tell()
            line = self._fh.readline()
            if not line:
                break
            if not line.endswith("\n") and self.follow:  # a line still being written
                self._fh.seek(pos)
                break
            self.lineno += 1
            new.extend(self.parser.parse_line(line, self.lineno))
        if sort:
            new.sort(key=lambda e: e.ts)
        with self.lock:
            for ev in new:
                self.engine.feed(ev)
        return len(new)

    def run_forever(self, interval: float = 1.0) -> None:
        while True:
            time.sleep(interval)
            self.read_available()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, watcher: Watcher, source: str, **kw):
        self.watcher, self.source = watcher, source
        super().__init__(*args, **kw)

    def log_message(self, fmt, *args):  # keep the terminal quiet
        pass

    def do_GET(self):  # noqa: N802
        if self.path.split("?")[0] == "/api/state":
            with self.watcher.lock:
                body = json.dumps(state(self.watcher.engine, self.source, self.watcher.follow)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ("", "/"):
            self.path = "/index.html"
        super().do_GET()


def serve(path: str, engine: Engine, host: str = "127.0.0.1", port: int = 8800, follow: bool = False,
          fmt: str = "auto", year=None, tz=None) -> None:
    watcher = Watcher(path, engine, fmt, year, tz, follow)
    if follow:
        threading.Thread(target=watcher.run_forever, daemon=True).start()
    web = Path(str(resources.files("vigil") / "web"))
    handler = partial(Handler, watcher=watcher, source=Path(path).name, directory=str(web))
    httpd = ThreadingHTTPServer((host, port), handler)
    print(f"vigil dashboard on http://{host}:{port}  ({len(engine.events):,} events, {len(engine.incidents)} incidents"
          f"{', following the file' if follow else ''})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
