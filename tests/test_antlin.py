"""End-to-end tests over real HTTPS with a throwaway CA and a fake wl-copy.

Run with:  python3 -m unittest -v
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import zlib
from datetime import datetime, timezone
from pathlib import Path

from antlin import certs, media
from antlin.config import Config, write_private
from antlin.server import AntlinServer, RateLimiter

HOST = "antlin-test.local"
TOKEN = "test-token-0123456789"
PASSPHRASE = "test-passphrase"


def make_png(w: int = 3, h: int = 2) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def make_jpeg_header(w: int, h: int) -> bytes:
    # SOI, APP0 (minimal), SOF0 with dimensions: enough for size detection.
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, h, w, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof0 + b"\xff\xd9"


class _Env:
    """A temp home for one test run: CA, cert, token and a fake wl-copy."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.clip_dir = root / "clip"
        self.clip_dir.mkdir()
        fake = root / "wl-copy"
        fake.write_text(f'#!/bin/sh\necho "$@" > "{self.clip_dir}/args"\ncat > "{self.clip_dir}/data"\n')
        fake.chmod(0o755)
        self.cfg = Config(
            config_dir=root / "config", data_dir=root / "data", hostname=HOST,
            bind="127.0.0.1", port=0, save_dir=root / "saved", wl_copy=str(fake),
            notify=False, mdns=False, max_bytes=1024 * 1024,
        )
        write_private(self.cfg.token_path, TOKEN + "\n")
        certs.create_ca(self.cfg, PASSPHRASE)
        certs.issue_server_cert(self.cfg, PASSPHRASE)

    def cleanup(self):
        self.tmp.cleanup()


class CertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = _Env()
        cls.cfg = cls.env.cfg

    @classmethod
    def tearDownClass(cls):
        cls.env.cleanup()

    def _text(self, path: Path) -> str:
        return subprocess.run(["openssl", "x509", "-in", str(path), "-noout", "-text"],
                              capture_output=True, text=True, check=True).stdout

    def test_private_files_are_0600(self):
        for p in (self.cfg.ca_key, self.cfg.server_key, self.cfg.token_path):
            self.assertEqual(p.stat().st_mode & 0o777, 0o600, p)

    def test_ca_key_is_encrypted(self):
        self.assertIn("ENCRYPTED", self.cfg.ca_key.read_text())

    def test_ca_is_name_constrained(self):
        text = self._text(self.cfg.ca_cert)
        self.assertIn("X509v3 Name Constraints: critical", text)
        self.assertIn(f"DNS:{HOST}", text)

    def test_server_cert_meets_apple_rules(self):
        text = self._text(self.cfg.server_cert)
        self.assertIn(f"DNS:{HOST}", text)
        self.assertIn("TLS Web Server Authentication", text)
        self.assertIn("sha256WithRSAEncryption" if "RSA" in text else "ecdsa-with-SHA256", text)
        days = (certs.expiry(self.cfg.server_cert) - datetime.now(timezone.utc)).days
        self.assertLess(days, 825)

    def test_ca_cannot_sign_other_names(self):
        """Name constraints: a cert for another host signed by our CA must not verify."""
        with tempfile.TemporaryDirectory() as tmp:
            other = Config(config_dir=Path(tmp) / "c", data_dir=Path(tmp) / "d", hostname="evil.example.com")
            other.ca_dir.mkdir(parents=True)
            other.ca_key.write_bytes(self.cfg.ca_key.read_bytes())
            other.ca_cert.write_bytes(self.cfg.ca_cert.read_bytes())
            certs.issue_server_cert(other, PASSPHRASE)
            r = subprocess.run(["openssl", "verify", "-CAfile", str(self.cfg.ca_cert), str(other.server_cert)],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("subtree", (r.stdout + r.stderr).lower())

    def test_wrong_passphrase(self):
        with self.assertRaises(certs.CertError) as ctx:
            certs.issue_server_cert(self.cfg, "wrong-passphrase")
        self.assertIn("passphrase", str(ctx.exception))

    def test_fingerprint_format(self):
        fp = certs.fingerprint(self.cfg.ca_cert)
        self.assertRegex(fp, r"^([0-9A-F]{2} ){31}[0-9A-F]{2}$")


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = _Env()
        cls.cfg = cls.env.cfg
        cls.server = AntlinServer(cls.cfg)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.client_ctx = ssl.create_default_context(cafile=str(cls.cfg.ca_cert))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.env.cleanup()

    def setUp(self):
        self.server.limiter = RateLimiter()
        for f in self.env.clip_dir.iterdir():
            f.unlink()

    # helpers
    def request(self, method, path, body=b"", headers=None, server_hostname=HOST, ctx=None):
        ctx = ctx or self.client_ctx
        port = self.port

        class Conn(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.create_connection(("127.0.0.1", port), timeout=10)
                self.sock = ctx.wrap_socket(sock, server_hostname=server_hostname)

        conn = Conn("127.0.0.1", port, context=ctx, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read() or b"{}")
        finally:
            conn.close()

    def post(self, body, token=TOKEN, ctype="application/octet-stream", **kw):
        headers = {"Content-Type": ctype}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return self.request("POST", "/clip", body, headers, **kw)

    def clip(self):
        return ((self.env.clip_dir / "args").read_text().strip(), (self.env.clip_dir / "data").read_bytes())

    # tests
    def test_health(self):
        status, body = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_png_goes_to_clipboard_and_is_saved(self):
        png = make_png()
        status, body = self.post(png, ctype="image/png")
        self.assertEqual((status, body["type"], body["result"]), (200, "image/png", "ok"))
        self.assertEqual(self.clip(), ("--type image/png", png))
        saved = list(self.cfg.save_dir.glob("antlin-*.png"))
        self.assertTrue(any(p.read_bytes() == png for p in saved))

    def test_png_sniffed_even_with_wrong_content_type(self):
        png = make_png()
        status, _ = self.post(png, ctype="text/plain")
        self.assertEqual(status, 200)
        self.assertEqual(self.clip()[0], "--type image/png")

    def test_text_trailing_newlines_stripped_and_not_saved(self):
        before = set(self.cfg.save_dir.glob("*")) if self.cfg.save_dir.exists() else set()
        status, body = self.post("rm -rf ~/oops\n\n".encode(), ctype="text/plain; charset=utf-8")
        self.assertEqual((status, body["type"]), (200, "text/plain"))
        self.assertEqual(self.clip(), ("--type text/plain", b"rm -rf ~/oops"))
        after = set(self.cfg.save_dir.glob("*")) if self.cfg.save_dir.exists() else set()
        self.assertEqual(before, after)

    def test_missing_and_bad_token(self):
        status, body = self.post(b"hi", token=None)
        self.assertEqual((status, body["result"]), (401, "error"))
        self.assertEqual(self.post(b"hi", token="nope")[0], 401)
        self.assertFalse((self.env.clip_dir / "data").exists())

    def test_rotated_token_applies_without_restart(self):
        try:
            write_private(self.cfg.token_path, "rotated-token\n")
            self.assertEqual(self.post(b"hi", token=TOKEN)[0], 401)
            self.assertEqual(self.post(b"hi", token="rotated-token")[0], 200)
        finally:
            write_private(self.cfg.token_path, TOKEN + "\n")

    def test_unsupported_type(self):
        self.assertEqual(self.post(b"GIF89a....", ctype="image/gif")[0], 415)
        self.assertEqual(self.post(b"\xff\xfe\x00binary", ctype="application/octet-stream")[0], 415)

    def test_too_large_rejected_before_upload(self):
        # Only headers are sent: the server must refuse from Content-Length alone,
        # without waiting for (or buffering) the oversized body.
        ctx, port = self.client_ctx, self.port
        sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname=HOST)
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
        conn.sock = sock
        conn.putrequest("POST", "/clip")
        conn.putheader("Authorization", f"Bearer {TOKEN}")
        conn.putheader("Content-Length", str(self.cfg.max_bytes + 1))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()

    def test_rate_limit_blocks_after_ten_bad_tokens(self):
        for _ in range(10):
            self.assertEqual(self.post(b"x", token="bad")[0], 401)
        self.assertEqual(self.post(b"x")[0], 429)  # even the right token is refused while blocked

    def test_wrong_hostname_rejected_by_client(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.post(b"x", server_hostname="someone-else.local")

    def test_untrusted_ca_rejected_by_client(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.post(b"x", ctx=ssl.create_default_context())

    def test_plain_http_does_not_work(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        with self.assertRaises((ConnectionError, http.client.HTTPException, OSError)):
            conn.request("POST", "/clip", body=b"x", headers={"Authorization": f"Bearer {TOKEN}"})
            conn.getresponse().read()
        conn.close()


class MediaTests(unittest.TestCase):
    def test_image_sizes(self):
        self.assertEqual(media.image_size(media.sniff(make_png(7, 5), "")), (7, 5))
        self.assertEqual(media.image_size(media.sniff(make_jpeg_header(1170, 2532), "")), (1170, 2532))

    def test_heic_detected(self):
        heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"
        self.assertEqual(media.sniff(heic, "application/octet-stream").mime, "image/heic")

    def test_describe_truncates_and_flattens(self):
        title, body = media.describe(media.Item("text/plain;charset=utf-8", ("word\n" * 50).encode()))
        self.assertTrue(title.startswith("Text"))
        self.assertLessEqual(len(body), 80)
        self.assertNotIn("\n", body)

    def test_prune_removes_only_old_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            old, new, other = d / "antlin-old.png", d / "antlin-new.png", d / "keep.txt"
            for p in (old, new, other):
                p.write_bytes(b"x")
            ten_days_ago = time.time() - 10 * 86400
            os.utime(old, (ten_days_ago, ten_days_ago))
            os.utime(other, (ten_days_ago, ten_days_ago))
            self.assertEqual(media.prune(d, 7), 1)
            self.assertFalse(old.exists())
            self.assertTrue(new.exists() and other.exists())


class RateLimiterTests(unittest.TestCase):
    def test_block_expires(self):
        rl = RateLimiter(max_failures=2, window=60, block=0.05)
        self.assertFalse(rl.fail("1.2.3.4"))
        self.assertTrue(rl.fail("1.2.3.4"))
        self.assertTrue(rl.is_blocked("1.2.3.4"))
        self.assertFalse(rl.is_blocked("5.6.7.8"))
        time.sleep(0.06)
        self.assertFalse(rl.is_blocked("1.2.3.4"))


if __name__ == "__main__":
    unittest.main()
