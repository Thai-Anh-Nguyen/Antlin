"""Private CA + server certificate management via the `openssl` command.

Python's stdlib can *serve* TLS but cannot *create* certificates, so we shell
out to openssl. The CA passphrase is passed through an environment variable of
the child process only (never on the command line, where `ps` could see it).

Choices that keep iOS happy:
  * CA is name-constrained to the single mDNS hostname: even if the CA key
    leaked, it could not be used to impersonate any other website.
  * Server cert: SAN = hostname, EKU = serverAuth, validity < 825 days,
    SHA-256 signature, P-256 key (Apple's rules for user-trusted CAs).
"""

from __future__ import annotations

import hashlib
import os
import secrets
import ssl
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .config import Config, write_private

CA_DAYS = 3650
SERVER_DAYS = 800  # Apple rejects TLS certs valid for more than 825 days
_PASS_ENV = "ANTLIN_CA_PASS"


class CertError(RuntimeError):
    pass


def _openssl(args: list[str], passphrase: str | None = None) -> str:
    env = dict(os.environ)
    if passphrase is not None:
        env[_PASS_ENV] = passphrase
    proc = subprocess.run(["openssl", *args], capture_output=True, text=True, env=env)
    if proc.returncode != 0:
        msg = proc.stderr.strip().splitlines()
        hint = " (wrong CA passphrase?)" if any("bad decrypt" in m or "maybe wrong password" in m for m in msg) else ""
        raise CertError(f"openssl {args[0]} failed{hint}: {msg[-1] if msg else 'unknown error'}")
    return proc.stdout


def ca_exists(cfg: Config) -> bool:
    return cfg.ca_key.exists() and cfg.ca_cert.exists()


def create_ca(cfg: Config, passphrase: str) -> None:
    if len(passphrase) < 8:
        raise CertError("CA passphrase must be at least 8 characters")
    cfg.ca_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    host = cfg.hostname
    with tempfile.TemporaryDirectory() as tmp:
        cnf = Path(tmp) / "ca.cnf"
        cnf.write_text(
            "[req]\n"
            "distinguished_name = dn\n"
            "prompt = no\n"
            "x509_extensions = v3_ca\n"
            "[dn]\n"
            f"CN = Antlin CA ({host})\n"
            "O = Antlin\n"
            "[v3_ca]\n"
            "basicConstraints = critical, CA:TRUE, pathlen:0\n"
            "keyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n"
            f"nameConstraints = critical, permitted;DNS:{host}\n"
        )
        key_tmp = Path(tmp) / "ca.key"
        _openssl(
            ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-aes-256-cbc", "-pass", f"env:{_PASS_ENV}", "-out", str(key_tmp)],
            passphrase,
        )
        _openssl(
            ["req", "-x509", "-new", "-config", str(cnf), "-key", str(key_tmp),
             "-passin", f"env:{_PASS_ENV}", "-sha256", "-days", str(CA_DAYS),
             "-out", str(Path(tmp) / "ca.crt")],
            passphrase,
        )
        write_private(cfg.ca_key, key_tmp.read_bytes())
        cfg.ca_cert.write_bytes((Path(tmp) / "ca.crt").read_bytes())
        os.chmod(cfg.ca_cert, 0o644)


def issue_server_cert(cfg: Config, passphrase: str) -> None:
    """(Re)issue the server key + certificate, signed by the existing CA."""
    if not ca_exists(cfg):
        raise CertError("No CA found. Run `antlin init` first.")
    host = cfg.hostname
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "req.cnf").write_text(
            "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\n" f"CN = {host}\n"
        )
        (t / "ext.cnf").write_text(
            "[srv]\n"
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = DNS:{host}\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid\n"
        )
        _openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                  "-out", str(t / "server.key")])
        _openssl(["req", "-new", "-config", str(t / "req.cnf"), "-key", str(t / "server.key"),
                  "-out", str(t / "server.csr")])
        _openssl(
            ["x509", "-req", "-in", str(t / "server.csr"),
             "-CA", str(cfg.ca_cert), "-CAkey", str(cfg.ca_key), "-passin", f"env:{_PASS_ENV}",
             "-set_serial", "0x" + secrets.token_hex(16), "-days", str(SERVER_DAYS), "-sha256",
             "-extfile", str(t / "ext.cnf"), "-extensions", "srv", "-out", str(t / "server.crt")],
            passphrase,
        )
        write_private(cfg.server_key, (t / "server.key").read_bytes())
        cfg.server_cert.write_bytes((t / "server.crt").read_bytes())
        os.chmod(cfg.server_cert, 0o644)


def ca_der(cfg: Config) -> bytes:
    return ssl.PEM_cert_to_DER_cert(cfg.ca_cert.read_text())


def fingerprint(cert_path: Path) -> str:
    """SHA-256 fingerprint formatted the way iOS Settings shows it: 'AB CD EF ...'."""
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_path.read_text())).hexdigest().upper()
    return " ".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def expiry(cert_path: Path) -> datetime:
    out = _openssl(["x509", "-in", str(cert_path), "-noout", "-enddate"]).strip()
    # notAfter=Feb 10 12:00:00 2029 GMT
    return datetime.strptime(out.split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
