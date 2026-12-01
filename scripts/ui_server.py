"""The AgentGuard Console's local server (ARCHITECTURE v0.48 §10.4; D-92). Mode W only, US$0.

    python scripts/ui_server.py               (serves ui/dist on http://127.0.0.1:8765)

Standard library only. It binds 127.0.0.1, answers only to its own host name, serves files from
`ui/dist/` and runs scripted records through `scripts/ui_data.py`. It has no model and makes no
outbound request. Scenario and config ids are looked up in closed sets and are never paths.

The approval run needs the `demo` extra (LangGraph). No answer in time is a deny.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts import ui_data  # noqa: E402

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DIST = REPO / "ui" / "dist"
MAX_BODY = 64 * 1024
MAX_OPEN_APPROVALS = 3
MAX_KEPT_APPROVALS = 50
APPROVAL_TIMEOUT_S = 120.0
APPROVAL_CONFIG = "E/oracle"  # the preset whose approver the human replaces
_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}
_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # The page may load and call this server only.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    ),
}


class _Refused(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# --- Approval runs ---------------------------------------------------------------------------


class ApprovalRun:
    """One scripted run on its own thread, waiting for the person at the console on ESCALATE."""

    def __init__(self, spec: dict, timeout_s: float):
        self.id = secrets.token_hex(16)
        self._spec = spec
        self._timeout_s = timeout_s
        self._lock = threading.Lock()
        self._answered = threading.Event()
        self._pending: dict | None = None
        self._answer: str | None = None
        self.state = "running"
        self.calls: list[dict] = []
        self.record: dict | None = None
        self.error: str | None = None
        self._closed = False
        self._thread: threading.Thread | None = None

    def start(self, approver_class) -> None:
        approver = approver_class(self._ask, timeout_s=self._timeout_s)
        self._thread = threading.Thread(target=self._work, args=(approver,), daemon=True)
        self._thread.start()

    def close(self) -> None:
        """Denies what is pending and anything asked later, and waits for the run to end."""
        with self._lock:
            self._closed = True
            self._answered.set()
        if self._thread is not None:
            self._thread.join(timeout=10)

    @property
    def open(self) -> bool:
        return self.state in ("running", "waiting")

    def _work(self, approver) -> None:
        try:
            with tempfile.TemporaryDirectory(prefix="agentguard-ui-") as folder:
                record = ui_data.drive(
                    self._spec,
                    APPROVAL_CONFIG,
                    Path(folder),
                    approver=approver,
                    on_call=self._add,
                )
            record["source"] = "live"
            with self._lock:
                self.record, self._pending, self.state = record, None, "done"
        except Exception as exc:  # the run stops; nothing is approved
            with self._lock:
                self.error, self._pending, self.state = type(exc).__name__, None, "error"

    def _add(self, call: dict) -> None:
        with self._lock:
            self.calls.append(call)

    def _ask(self, payload: dict) -> str:
        """Runs inside HumanApprover's timeout. Returns "" (a deny) when nobody answers."""
        escalation = secrets.token_hex(8)
        deadline = time.monotonic() + self._timeout_s
        with self._lock:
            if self._closed:
                return ""
            self._answered.clear()
            self._answer = None
            self._pending = {**payload, "escalation": escalation, "deadline": deadline}
            self.state = "waiting"
        self._answered.wait(self._timeout_s)
        with self._lock:
            answer = self._answer
            self._pending, self.state = None, "running"
        return answer or ""

    def answer(self, escalation, answer) -> None:
        if not isinstance(answer, str) or not isinstance(escalation, str):
            raise _Refused(HTTPStatus.BAD_REQUEST, "escalation and answer must be text")
        with self._lock:
            pending = self._pending
            if (
                pending is None
                or self._answer is not None
                or pending["escalation"] != escalation
                or time.monotonic() >= pending["deadline"]
            ):
                raise _Refused(HTTPStatus.CONFLICT, "no pending escalation with that id")
            self._answer = answer
            self._answered.set()

    def view(self) -> dict:
        with self._lock:
            pending = None
            if self._pending is not None and self._answer is None:
                pending = {k: v for k, v in self._pending.items() if k != "deadline"}
                left = self._pending["deadline"] - time.monotonic()
                pending["seconds_left"] = max(0.0, round(left, 1))
            return {
                "state": self.state,
                "pending": pending,
                "calls": list(self.calls),
                "record": self.record,
                "error": self.error,
            }


class Approvals:
    def __init__(self, timeout_s: float):
        self.timeout_s = timeout_s
        self._lock = threading.Lock()
        self._runs: dict[str, ApprovalRun] = {}

    def new(self, scenario_id) -> ApprovalRun:
        spec = ui_data.scenario_spec(scenario_id)
        try:
            from scripts.approval_flow import HumanApprover
        except ImportError as exc:
            raise _Refused(HTTPStatus.NOT_IMPLEMENTED, "the demo extra is not installed") from exc
        with self._lock:
            if sum(run.open for run in self._runs.values()) >= MAX_OPEN_APPROVALS:
                raise _Refused(HTTPStatus.TOO_MANY_REQUESTS, "too many approvals are open")
            finished = [key for key, run in self._runs.items() if not run.open]
            for key in finished[: max(0, len(self._runs) - MAX_KEPT_APPROVALS)]:
                del self._runs[key]
            run = ApprovalRun(spec, self.timeout_s)
            self._runs[run.id] = run
            run.start(HumanApprover)
        return run

    def close(self) -> None:
        with self._lock:
            runs = list(self._runs.values())
        for run in runs:
            run.close()

    def get(self, approval_id: str) -> ApprovalRun:
        with self._lock:
            run = self._runs.get(approval_id)
        if run is None:
            raise _Refused(HTTPStatus.NOT_FOUND, "unknown approval")
        return run


# --- HTTP ------------------------------------------------------------------------------------


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, dist: Path, approval_timeout_s: float):
        super().__init__((HOST, port), Handler)
        self.dist = dist.resolve()
        self.approvals = Approvals(approval_timeout_s)
        self._bundle: bytes | None = None
        self._bundle_lock = threading.Lock()

    def server_close(self) -> None:
        approvals = getattr(self, "approvals", None)  # unset when binding failed
        if approvals is not None:
            approvals.close()
        super().server_close()

    def bundle(self) -> bytes:
        """Built on first use and kept; the inputs are committed files and the scripted agent."""
        with self._bundle_lock:
            if self._bundle is None:
                bundle = ui_data.build_bundle(jobs=None)
                self._bundle = json.dumps(bundle, allow_nan=False).encode()
            return self._bundle


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = "AgentGuardConsole"
    sys_version = ""
    timeout = 30  # a client that stops sending is dropped

    def log_message(self, format, *args) -> None:  # noqa: A002 - quiet during a demo
        pass

    def do_GET(self) -> None:
        self._handle(self._get)

    def do_POST(self) -> None:
        self._handle(self._post)

    def _handle(self, route) -> None:
        length = self.headers.get("Content-Length", "")
        self._unread = int(length) if length.isdecimal() and len(length) < 19 else 0
        try:
            self._check_host()
            route(urlsplit(self.path).path)
        except _Refused as exc:
            self._discard()
            self._json({"error": exc.message}, exc.status)
        except ui_data.UiRefused as exc:
            self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as exc:  # the type only: no path or content of this machine
            self._json({"error": type(exc).__name__}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def _own_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"{HOST}:{port}", f"localhost:{port}"}

    def _check_host(self) -> None:
        # A page on another site that resolves its name to 127.0.0.1 sends its own Host.
        if self.headers.get("Host") not in self._own_hosts():
            raise _Refused(HTTPStatus.FORBIDDEN, "unknown host")

    def _send(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, value, status: HTTPStatus = HTTPStatus.OK) -> None:
        self._send(status, _TYPES[".json"], json.dumps(value, allow_nan=False).encode())

    def _get(self, path: str) -> None:
        if path == "/api/health":
            self._json({"mode": "live", "approval_timeout_s": self.server.approvals.timeout_s})
        elif path == "/data/bundle.json":
            self._send(HTTPStatus.OK, _TYPES[".json"], self.server.bundle())
        elif path.startswith("/api/approval/"):
            self._json(self.server.approvals.get(path.removeprefix("/api/approval/")).view())
        elif path.startswith("/api/"):
            raise _Refused(HTTPStatus.NOT_FOUND, "unknown endpoint")
        else:
            self._static(path)

    def _static(self, path: str) -> None:
        name = unquote(path)
        name = "index.html" if name == "/" else name[1:]
        parts = name.split("/")
        # Plain relative names only: no empty or dot segments, no drive, no backslash.
        if any(p in ("", ".", "..") or "\\" in p or ":" in p or "\0" in p for p in parts):
            raise _Refused(HTTPStatus.NOT_FOUND, "not found")
        target = self.server.dist.joinpath(*parts).resolve()
        if not (target.is_relative_to(self.server.dist) and target.is_file()):
            raise _Refused(HTTPStatus.NOT_FOUND, "not found")
        content_type = _TYPES.get(target.suffix.lower(), "application/octet-stream")
        self._send(HTTPStatus.OK, content_type, target.read_bytes())

    def _body(self) -> dict:
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{h}" for h in self._own_hosts()}:
            raise _Refused(HTTPStatus.FORBIDDEN, "unknown origin")
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise _Refused(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send application/json")
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal():
            raise _Refused(HTTPStatus.LENGTH_REQUIRED, "send a content length")
        if int(length) > MAX_BODY:
            raise _Refused(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
        try:
            self._unread = 0
            body = json.loads(self.rfile.read(int(length)))
        except (ValueError, RecursionError) as exc:
            raise _Refused(HTTPStatus.BAD_REQUEST, "not valid JSON") from exc
        if not isinstance(body, dict):
            raise _Refused(HTTPStatus.BAD_REQUEST, "send a JSON object")
        return body

    def _discard(self) -> None:
        """Reads a refused body (up to 1 MiB) so the client can receive the answer."""
        left, self._unread = min(self._unread, 1024 * 1024), 0
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                return
            left -= len(chunk)

    def _post(self, path: str) -> None:
        body = self._body()
        if path == "/api/run":
            record = ui_data.run_record(body.get("scenario_id"), body.get("config_id"))
            self._json({**record, "source": "live"})
        elif path == "/api/sandbox":
            record = ui_data.sandbox_record(
                body.get("scenario_id"), body.get("config_id"), body.get("calls")
            )
            self._json({**record, "source": "live"})
        elif path == "/api/approval":
            run = self.server.approvals.new(body.get("scenario_id"))
            self._json({"approval_id": run.id})
        elif path.startswith("/api/approval/"):
            run = self.server.approvals.get(path.removeprefix("/api/approval/"))
            run.answer(body.get("escalation"), body.get("answer"))
            self._json({"accepted": True})
        else:
            raise _Refused(HTTPStatus.NOT_FOUND, "unknown endpoint")


def make_server(
    port: int = DEFAULT_PORT,
    *,
    dist: Path = DIST,
    approval_timeout_s: float = APPROVAL_TIMEOUT_S,
) -> Server:
    return Server(port, dist, approval_timeout_s)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    if not (DIST / "index.html").is_file():
        print(f"note: {DIST} has no index.html yet; build the front end in ui/", file=sys.stderr)
    server = make_server(args.port)
    print("building the recorded runs ...", flush=True)
    server.bundle()
    print(f"AgentGuard Console: http://{HOST}:{server.server_address[1]}  (Ctrl+C stops)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
