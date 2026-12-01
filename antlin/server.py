"""HTTPS receiver: POST /clip with a bearer token puts the body on the clipboard."""

from __future__ import annotations

import hmac
import json
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, media
from .config import Config, read_token


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


class RateLimiter:
    """After `max_failures` bad tokens within `window` seconds, block the IP for `block` seconds."""

    def __init__(self, max_failures: int = 10, window: float = 60, block: float = 300):
        self.max_failures, self.window, self.block = max_failures, window, block
        self._fails: dict[str, deque[float]] = defaultdict(deque)
        self._blocked: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            until = self._blocked.get(ip)
            if until is None:
                return False
            if time.monotonic() >= until:
                del self._blocked[ip]
                return False
            return True

    def fail(self, ip: str) -> bool:
        """Record a failure; return True if this failure caused a new block."""
        now = time.monotonic()
        with self._lock:
            q = self._fails[ip]
            q.append(now)
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max_failures:
                self._blocked[ip] = now + self.block
                del self._fails[ip]
                return True
            return False


class Handler(BaseHTTPRequestHandler):
    server: "AntlinServer"
    protocol_version = "HTTP/1.1"
    server_version = "Antlin"
    sys_version = ""
    timeout = 20  # seconds; also bounds the TLS handshake

    def log_message(self, fmt: str, *args) -> None:
        log(f"{self.client_address[0]} {fmt % args}")

    def _reply(self, code: int, payload: dict) -> None:
        # "result" is a plain string because iOS Shortcuts compares text more reliably than booleans.
        payload = {"result": "ok" if payload.get("ok") else "error", **payload}
        body = (json.dumps(payload) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self) -> None:
        if self.path == "/health":
            self._reply(200, {"ok": True, "app": "antlin", "version": __version__})
        else:
            self._reply(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        cfg, ip = self.server.cfg, self.client_address[0]
        if self.path != "/clip":
            return self._reply(404, {"ok": False, "error": "not found"})
        if self.server.limiter.is_blocked(ip):
            return self._reply(429, {"ok": False, "error": "too many bad tokens, try again later"})

        # Authenticate before reading the body, so strangers can't make us buffer 25 MB.
        if not self._token_ok():
            if self.server.limiter.fail(ip):
                log(f"blocking {ip} for {int(self.server.limiter.block)}s after repeated bad tokens")
                if cfg.notify:
                    media.notify("Antlin blocked a device", f"{ip} sent too many wrong tokens", "critical")
            return self._reply(401, {"ok": False, "error": "bad or missing token"})

        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            return self._reply(411, {"ok": False, "error": "Content-Length required"})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._reply(411, {"ok": False, "error": "Content-Length required"})
        if length <= 0:
            return self._reply(400, {"ok": False, "error": "empty body"})
        if length > cfg.max_bytes:
            return self._reply(413, {"ok": False, "error": f"body larger than {cfg.max_bytes} bytes"})

        data = self.rfile.read(length)
        if len(data) != length:
            return self._reply(400, {"ok": False, "error": "body shorter than Content-Length"})

        try:
            item = media.sniff(data, self.headers.get("Content-Type", ""))
        except media.UnsupportedMedia as exc:
            return self._reply(415, {"ok": False, "error": str(exc)})

        try:
            with self.server.clip_lock:
                item = self.server.deliver(item)
        except (OSError, subprocess.SubprocessError) as exc:
            log(f"clipboard error: {exc}")
            return self._reply(500, {"ok": False, "error": "could not set the clipboard"})
        self._reply(200, {"ok": True, "type": item.mime.split(";")[0]})

    def _token_ok(self) -> bool:
        # Log *why* auth failed (never the token itself) to make Shortcut setup debuggable.
        ip = self.client_address[0]
        header = self.headers.get("Authorization")
        if header is None:
            log(f"{ip} auth failed: no Authorization header (check the header Key spelling)")
            return False
        scheme, _, given = header.strip().partition(" ")
        if scheme.lower() != "bearer":
            log(f"{ip} auth failed: header value must start with 'Bearer ' (word Bearer, then a space)")
            return False
        given = given.strip()
        try:
            expected = read_token(self.server.cfg)  # re-read so rotate-token needs no restart
        except OSError:
            log("token file missing: run `antlin init`")
            return False
        if expected and hmac.compare_digest(given.encode(), expected.encode()):
            return True
        log(f"{ip} auth failed: token mismatch (got {len(given)} chars, expected {len(expected)})")
        return False


class AntlinServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg: Config, context: ssl.SSLContext | None = None):
        self.cfg = cfg
        if ":" in cfg.bind:
            # "::" = IPv6 *and* IPv4 (dual-stack, see server_bind): iPhones often try IPv6 first.
            self.address_family = socket.AF_INET6
        self.limiter = RateLimiter()
        self.clip_lock = threading.Lock()
        super().__init__((cfg.bind, cfg.port), Handler)
        ctx = context or make_context(cfg)
        # Handshake lazily inside the per-connection thread, so one slow client
        # can't stall the accept loop.
        self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def deliver(self, item: media.Item) -> media.Item:
        if item.mime == "image/heic":
            item = media.heic_to_png(item)
        if item.is_image:
            size = media.image_size(item)
            if size:
                item.width, item.height = size
        media.to_clipboard(item, self.cfg.wl_copy)
        saved = media.save(item, self.cfg.save_dir)
        log(f"clipboard <- {item.mime} ({len(item.data)} bytes){f' saved {saved.name}' if saved else ''}")
        if self.cfg.notify:
            media.notify(*media.describe(item))
        return item

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        # Failed handshakes, port scanners and dropped connections are normal noise.
        if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError)):
            log(f"{client_address[0]} connection error: {exc.__class__.__name__}: {exc}")
        else:
            super().handle_error(request, client_address)


def make_context(cfg: Config) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg.server_cert, cfg.server_key)
    return ctx


def _prune_loop(cfg: Config, stop: threading.Event) -> None:
    while not stop.is_set():
        n = media.prune(cfg.save_dir, cfg.retention_days)
        if n:
            log(f"pruned {n} saved item(s) older than {cfg.retention_days} days")
        stop.wait(3600)


def _publish_mdns(cfg: Config) -> subprocess.Popen | None:
    """Advertise _antlin._tcp so the service is discoverable (the hostname itself is Avahi's job)."""
    try:
        return subprocess.Popen(
            ["avahi-publish-service", f"Antlin on {cfg.hostname.removesuffix('.local')}",
             "_antlin._tcp", str(cfg.port), "path=/clip"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except OSError:
        log("avahi-publish-service not found; skipping service advertisement")
        return None


def serve(cfg: Config) -> int:
    httpd = AntlinServer(cfg)
    stop = threading.Event()
    threading.Thread(target=_prune_loop, args=(cfg, stop), daemon=True).start()
    mdns = _publish_mdns(cfg) if cfg.mdns else None

    def _shutdown(signum, frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    log(f"antlin {__version__} listening on {cfg.url}")
    try:
        httpd.serve_forever()
    finally:
        stop.set()
        httpd.server_close()
        if mdns:
            mdns.terminate()
    return 0
