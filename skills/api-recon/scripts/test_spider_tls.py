"""spider_mpa.py verifies TLS certificates and host names by default, so the --cookie session is never sent over a
connection an on-path party could terminate; --insecure turns verification off for lab targets and warns (#842).
Loopback HTTPS servers with a throwaway CA made by the openssl CLI at test time; synthetic data only.

Run: python3 -m unittest skills/api-recon/scripts/test_spider_tls.py
(SPIDER_MPA=<path> tests another copy of the script.)
"""
import contextlib
import io
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from test_spider_mpa import COOKIE, Recorder, html, load, make_handler


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def make_pki(d):
    """A CA and two leaf certificates signed by it: one for IP 127.0.0.1, one for another name only."""
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
            "-subj", "/CN=spider-test-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    for name, san in (("good", "IP:127.0.0.1"), ("wrong", "DNS:other.test")):
        with open(os.path.join(d, name + ".ext"), "w") as fh:
            fh.write(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                     "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key", "-out", name + ".csr",
                "-subj", "/CN=" + name, cwd=d)
        openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", name + ".pem", "-days", "2", "-extfile", name + ".ext", cwd=d)


class TLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._pki = tempfile.TemporaryDirectory()
        cls.pki = cls._pki.name
        make_pki(cls.pki)

    @classmethod
    def tearDownClass(cls):
        cls._pki.cleanup()

    def serve(self, leaf):
        rec = Recorder()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(rec, lambda p: html("/page") if p == "/" else html()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(self.pki, leaf + ".pem"), os.path.join(self.pki, leaf + ".key"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(t.join, 5)
        self.addCleanup(srv.shutdown)
        return f"https://127.0.0.1:{srv.server_port}", rec

    def crawl(self, base, *extra, trust_ca=False):
        out = tempfile.TemporaryDirectory()
        self.addCleanup(out.cleanup)
        env = {"SSL_CERT_FILE": os.path.join(self.pki, "ca.pem") if trust_ca else os.path.join(self.pki, "none.pem"),
               "SSL_CERT_DIR": os.path.join(self.pki, "nodir")}
        argv = ["spider_mpa.py", base, out.name, "--cookie", COOKIE, "--delay", "0", "--max", "5", *extra]
        err = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", argv), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            load().main()
        return err.getvalue()

    def test_untrusted_certificate_gets_no_request_and_no_cookie(self):
        base, rec = self.serve("good")  # signed by a CA the client does not trust
        err = self.crawl(base)
        self.assertEqual(rec.snapshot(), [], "a request (with the session cookie) went over an unverified connection")
        self.assertIn("not verified", err)
        self.assertIn("--insecure", err)

    def test_host_name_mismatch_gets_no_request(self):
        base, rec = self.serve("wrong")  # trusted CA, certificate for another name
        self.crawl(base, trust_ca=True)
        self.assertEqual(rec.snapshot(), [], "a certificate for another host name was accepted")

    def test_verified_certificate_crawls_with_cookie(self):
        base, rec = self.serve("good")
        err = self.crawl(base, trust_ca=True)
        calls = rec.snapshot()
        self.assertIn("/", [p for p, _ in calls])
        self.assertIn("/page", [p for p, _ in calls])
        self.assertTrue(all(c == COOKIE for _, c in calls), calls)
        self.assertNotIn("--insecure", err)

    def test_insecure_is_explicit_and_warns(self):
        base, rec = self.serve("good")
        err = self.crawl(base, "--insecure")
        self.assertIn("/", [p for p, _ in rec.snapshot()])
        self.assertIn("NOT verified", err)

    def test_context_table(self):
        mod = load()
        for insecure, mode, hostname in ((False, ssl.CERT_REQUIRED, True), (True, ssl.CERT_NONE, False)):
            with self.subTest(insecure=insecure):
                ctx = mod.tls_context(insecure)
                self.assertEqual(ctx.verify_mode, mode)
                self.assertEqual(ctx.check_hostname, hostname)
        # the module-level opener (used before main parses the flags) verifies
        https = [h for h in mod.OPENER.handlers if isinstance(h, mod.urllib.request.HTTPSHandler)]
        self.assertEqual(len(https), 1)
        self.assertEqual(https[0]._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(https[0]._context.check_hostname)


if __name__ == "__main__":
    unittest.main()
