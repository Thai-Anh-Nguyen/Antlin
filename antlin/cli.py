"""Command line interface: `antlin <command>`."""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import __version__, certs
from .config import SERVICE_NAME, Config, read_token, write_private

SHARE_SECONDS = 120


# Helpers -----------------------------------------------------------------

def _qr(text: str) -> None:
    if shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "ANSIUTF8", "-m", "2", text])
    else:
        print("(install `qrencode` to show this as a QR code)")


def _systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", "--user", *args, SERVICE_NAME], capture_output=True, text=True)


def _service_active() -> bool:
    return _systemctl("is-active").stdout.strip() == "active"


def _ask_passphrase(confirm: bool) -> str:
    env = os.environ.get("ANTLIN_CA_PASSPHRASE")  # for automated setups/tests only
    if env:
        return env
    while True:
        p1 = getpass.getpass("CA passphrase (min 8 chars): ")
        if not confirm:
            return p1
        if len(p1) < 8:
            print("Too short, try again.")
            continue
        if p1 == getpass.getpass("Repeat passphrase: "):
            return p1
        print("Passphrases didn't match, try again.")


def _show_token(cfg: Config) -> None:
    token = read_token(cfg)
    print("Bearer token (scan with the iPhone camera, then copy it into your Shortcuts):\n")
    _qr(token)
    print(f"\n  {token}\n")


def _avahi_hostname() -> str | None:
    try:
        out = subprocess.run(
            ["busctl", "--system", "call", "org.freedesktop.Avahi", "/",
             "org.freedesktop.Avahi.Server", "GetHostNameFqdn"],
            capture_output=True, text=True, timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    # output looks like: s "my-laptop.local"
    return out.stdout.strip().partition(" ")[2].strip('"').lower() or None


def _local_ips() -> list[str]:
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                             capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    ips = []
    for line in out.splitlines():
        parts = line.split()
        iface, addr = parts[1], parts[3]
        if iface.startswith(("wl", "en", "eth")):
            ips.append(f"{addr} ({iface})")
    return ips


_LAN_IFACE_PREFIXES = ("wl", "en", "eth")


def _iface_of(addr: str) -> str | None:
    try:
        out = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[3].split("/")[0] == addr:
            return parts[1].split("@")[0]
    return None


def _unreachable_mdns_answers(hostname: str) -> list[str]:
    """Addresses Avahi hands out for our name that belong to VPN/container/VM interfaces.

    A phone that picks one of those times out, because they aren't on the Wi-Fi.
    """
    bad = []
    for flag in ("-4", "-6"):
        try:
            out = subprocess.run(["avahi-resolve", flag, "-n", hostname],
                                 capture_output=True, text=True, timeout=5).stdout.split()
        except (OSError, subprocess.SubprocessError):
            continue
        if len(out) == 2:
            iface = _iface_of(out[1])
            if iface and not iface.startswith(_LAN_IFACE_PREFIXES):
                bad.append(f"{out[1]} ({iface})")
    return bad


def _firewall_allows(port: int) -> str:
    if not shutil.which("firewall-cmd"):
        return "firewalld not installed"
    try:
        out = subprocess.run(["firewall-cmd", "--list-ports"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if out.returncode != 0:
        return "unknown (firewalld not running?)"
    for entry in out.stdout.split():
        spec, _, proto = entry.partition("/")
        lo, _, hi = spec.partition("-")
        if proto == "tcp" and int(lo) <= port <= int(hi or lo):
            return f"open in default zone ({entry})"
    return f"NOT open — run: sudo firewall-cmd --permanent --add-port={port}/tcp && sudo firewall-cmd --reload"


# Commands ----------------------------------------------------------------

def cmd_init(cfg: Config, args) -> int:
    if not cfg.token_path.exists():
        write_private(cfg.token_path, secrets.token_urlsafe(32) + "\n")
        print(f"Created token        {cfg.token_path}")
    else:
        print(f"Token exists         {cfg.token_path}")

    need_ca, need_cert = not certs.ca_exists(cfg), not cfg.server_cert.exists()
    if need_ca or need_cert:
        if need_ca:
            print(f"\nCreating a private certificate authority for {cfg.hostname}.")
            print("Its key is encrypted with a passphrase you'll only need again for `antlin renew-cert`.")
        passphrase = _ask_passphrase(confirm=need_ca)
        if need_ca:
            certs.create_ca(cfg, passphrase)
            print(f"Created CA           {cfg.ca_cert}")
        certs.issue_server_cert(cfg, passphrase)
        print(f"Created server cert  {cfg.server_cert}")
    else:
        print(f"CA + cert exist      {cfg.data_dir}")

    print("\nNext: put the CA on your iPhone with `antlin share-ca`, then show the token with `antlin token`.")
    return 0


def cmd_serve(cfg: Config, args) -> int:
    from .server import serve

    for path in (cfg.token_path, cfg.server_cert, cfg.server_key):
        if not path.exists():
            print(f"Missing {path}. Run `antlin init` first.", file=sys.stderr)
            return 1
    return serve(cfg)


def cmd_pause(cfg: Config, args) -> int:
    r = _systemctl("stop")
    print("Paused: nothing is listening now." if r.returncode == 0 else r.stderr.strip())
    return r.returncode


def cmd_resume(cfg: Config, args) -> int:
    r = _systemctl("start")
    print("Resumed: listening again." if r.returncode == 0 else r.stderr.strip())
    return r.returncode


def cmd_status(cfg: Config, args) -> int:
    ok = True
    active = _service_active()
    print(f"Service      {'running' if active else 'stopped (antlin resume to start)'}")
    print(f"URL          {cfg.url}")

    actual = _avahi_hostname()
    if actual is None:
        print("mDNS name    unknown (is avahi-daemon running?)")
        ok = False
    elif actual != cfg.hostname:
        ok = False
        print(f"mDNS name    PROBLEM: Avahi is announcing '{actual}', not '{cfg.hostname}'.")
        print("             Another device on this network is probably using the same name, so Avahi")
        print("             renamed this laptop. Your iPhone will look up the wrong machine (or none),")
        print("             and the certificate only matches the original name, so transfers will fail.")
        print("             Fix: rename the other device, or reconnect/restart avahi-daemon once it has")
        print("             left the network (`sudo systemctl restart avahi-daemon`).")
    else:
        print(f"mDNS name    {actual} (ok)")
    if actual:
        bad = _unreachable_mdns_answers(actual)
        if bad:
            ok = False
            print(f"mDNS addrs   PROBLEM: the name also points to {', '.join(bad)}.")
            print("             Those are VPN/container/VM interfaces your iPhone can't reach, so requests")
            print("             randomly time out. Limit Avahi to your real network interfaces: see")
            print("             README → Troubleshooting → 'The request timed out'.")

    print("Local IPs    " + (", ".join(_local_ips()) or "none — not connected?"))
    print(f"Firewall     {_firewall_allows(cfg.port)}")
    print(f"Token        {'present' if cfg.token_path.exists() else 'MISSING (antlin init)'}")

    if cfg.server_cert.exists():
        exp = certs.expiry(cfg.server_cert)
        days = (exp - datetime.now(timezone.utc)).days
        warn = "  ← renew soon: antlin renew-cert" if days < 30 else ""
        print(f"Server cert  expires {exp:%Y-%m-%d} ({days} days){warn}")
        if days < 30:
            ok = False
    else:
        print("Server cert  MISSING (antlin init)")
        ok = False
    if cfg.ca_cert.exists():
        print(f"CA SHA-256   {certs.fingerprint(cfg.ca_cert)}")
    return 0 if ok else 1


def cmd_token(cfg: Config, args) -> int:
    _show_token(cfg)
    return 0


def cmd_rotate_token(cfg: Config, args) -> int:
    write_private(cfg.token_path, secrets.token_urlsafe(32) + "\n")
    print("New token written. The old one stops working immediately.")
    print("Update the token in BOTH iPhone Shortcuts.\n")
    _show_token(cfg)
    return 0


def cmd_renew_cert(cfg: Config, args) -> int:
    certs.issue_server_cert(cfg, _ask_passphrase(confirm=False))
    print(f"New server cert, valid until {certs.expiry(cfg.server_cert):%Y-%m-%d}. The iPhone needs no changes.")
    if _service_active():
        _systemctl("restart")
        print("Service restarted.")
    return 0


def cmd_share_ca(cfg: Config, args) -> int:
    if not cfg.ca_cert.exists():
        print("No CA yet. Run `antlin init` first.", file=sys.stderr)
        return 1
    der = certs.ca_der(cfg)
    fp = certs.fingerprint(cfg.ca_cert)
    url = f"http://{cfg.hostname}:{cfg.port}/antlin-ca.cer"

    class CAHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/antlin-ca.cer":
                self.send_response(200)
                self.send_header("Content-Type", "application/x-x509-ca-cert")
                self.send_header("Content-Disposition", 'attachment; filename="antlin-ca.cer"')
                self.send_header("Content-Length", str(len(der)))
                self.end_headers()
                self.wfile.write(der)
            else:
                self.send_error(404)

        def log_message(self, fmt, *a):
            print(f"  {self.client_address[0]} {fmt % a}")

    class DualStackHTTPServer(HTTPServer):
        address_family = socket.AF_INET6 if ":" in cfg.bind else socket.AF_INET

        def server_bind(self):
            if self.address_family == socket.AF_INET6:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()

    was_active = _service_active()
    if was_active:
        _systemctl("stop")  # free the port for a moment
    try:
        httpd = DualStackHTTPServer((cfg.bind, cfg.port), CAHandler)
    except OSError as exc:
        print(f"Can't listen on port {cfg.port}: {exc}", file=sys.stderr)
        if was_active:
            _systemctl("start")
        return 1

    print("On your iPhone (same Wi-Fi), open this in Safari:\n")
    _qr(url)
    print(f"\n  {url}\n")
    print("Then: Settings → Profile Downloaded → Install. Before trusting it, tap the certificate,")
    print("scroll to Fingerprints → SHA-256, and check it matches EXACTLY:\n")
    print(f"  {fp}\n")
    print("Last: Settings → General → About → Certificate Trust Settings → enable 'Antlin CA'.")
    print(f"\nServing for {SHARE_SECONDS} seconds (plain HTTP is fine here: the fingerprint check is what")
    print("proves you got the right certificate). Ctrl+C to stop early.")

    timer = threading.Timer(SHARE_SECONDS, httpd.shutdown)
    timer.start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        timer.cancel()
        httpd.server_close()
        if was_active:
            _systemctl("start")
            print("Antlin service restarted.")
    return 0


COMMANDS = {
    "init": (cmd_init, "create token, private CA and server certificate"),
    "serve": (cmd_serve, "run the receiver in the foreground (systemd uses this)"),
    "pause": (cmd_pause, "stop the background service (e.g. on public Wi-Fi)"),
    "resume": (cmd_resume, "start the background service again"),
    "status": (cmd_status, "show service, network name, firewall and certificate health"),
    "token": (cmd_token, "show the bearer token (QR code) for the iPhone Shortcuts"),
    "rotate-token": (cmd_rotate_token, "replace the token (old one stops working)"),
    "renew-cert": (cmd_renew_cert, "reissue the server certificate from the same CA"),
    "share-ca": (cmd_share_ca, f"serve the CA certificate to your iPhone for {SHARE_SECONDS}s"),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="antlin", description="iPhone → Wayland clipboard over your local network.")
    parser.add_argument("--version", action="version", version=f"antlin {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")
    for name, (_, help_text) in COMMANDS.items():
        sub.add_parser(name, help=help_text)
    args = parser.parse_args(argv)
    cfg = Config.load()
    try:
        return COMMANDS[args.command][0](cfg, args)
    except certs.CertError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"error: {exc.filename} not found. Did you run `antlin init`?", file=sys.stderr)
        return 1
