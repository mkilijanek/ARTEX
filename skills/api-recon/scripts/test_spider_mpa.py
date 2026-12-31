"""spider_mpa.py stays on the crawl origin: links and redirects to any other origin are not fetched, so the --cookie
session never leaves it (GHSA-wfhx-x3f7-g5pw). Loopback servers and synthetic data only.

Run: python3 -m unittest skills/api-recon/scripts/test_spider_mpa.py
(SPIDER_MPA=<path> tests another copy of the script.)
"""
import contextlib
import importlib.util
import io
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = pathlib.Path(os.environ.get("SPIDER_MPA") or HERE / "spider_mpa.py")
COOKIE = "session=synthetic-test-cookie"


def load():
    spec = importlib.util.spec_from_file_location("spider_mpa_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Recorder:
    """Requests one loopback server received: (path, Cookie header)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.calls = []

    def add(self, path, cookie):
        with self.lock:
            self.calls.append((path, cookie))

    def snapshot(self):
        with self.lock:
            return list(self.calls)


def make_handler(rec, routes):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            rec.add(self.path, self.headers.get("Cookie"))
            status, headers, body = routes(self.path)
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def html(*hrefs):
    return 200, [("Content-Type", "text/html")], ("<p>page</p>" + "".join(f'<a href="{h}">x</a>' for h in hrefs)).encode()


def redirect(location):
    return 302, [("Location", location)], b""


class OriginTable(unittest.TestCase):
    """http_origin: the exact comparison that replaced the string prefix check. Each row of DIFFERENT is a member of
    the bypass class a prefix check lets through, or another origin; a reintroduced prefix or host-only check fails."""

    SAME = [
        ("https://app.example", "https://app.example/"),
        ("https://app.example", "https://app.example:443/login"),
        ("https://App.Example", "HTTPS://app.example/x?y=1"),
        ("http://app.example", "http://app.example:80/"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080/a/b"),
        ("http://[::1]", "http://[::1]:80/"),
    ]
    DIFFERENT = [
        ("https://app.example", "https://app.example.other.test/"),  # host suffix
        ("https://app.example", "https://app.examplex.test/"),  # host continues
        ("https://app.example", "https://app.example@other.test/"),  # userinfo, real host is other.test
        ("http://127.0.0.1:80", "http://127.0.0.1:8080/"),  # port prefix
        ("http://127.0.0.1:4567", "http://127.0.0.1:45678/"),  # port prefix
        ("https://app.example", "http://app.example/"),  # scheme
        ("https://app.example", "https://app.example:8443/"),  # port
        ("https://app.example", "https://sub.app.example/"),  # subdomain
    ]
    INVALID = ["file:///etc/hostname", "https:///nohost", "http://app.example:bad/", "javascript:alert(1)",
               "ftp://app.example/", "app.example/path"]

    @classmethod
    def setUpClass(cls):
        cls.mod = load()

    def test_same_origin(self):
        for a, b in self.SAME:
            with self.subTest(a=a, b=b):
                self.assertIsNotNone(self.mod.http_origin(a))
                self.assertEqual(self.mod.http_origin(a), self.mod.http_origin(b))

    def test_different_origin(self):
        for a, b in self.DIFFERENT:
            with self.subTest(a=a, b=b):
                self.assertIsNotNone(self.mod.http_origin(a))
                self.assertNotEqual(self.mod.http_origin(a), self.mod.http_origin(b))

    def test_invalid(self):
        for u in self.INVALID:
            with self.subTest(url=u):
                self.assertIsNone(self.mod.http_origin(u))


class Crawl(unittest.TestCase):
    """Two loopback servers: the crawl target A and another origin B whose port begins with A's whole port, so a
    prefix check on "http://127.0.0.1:<A>" matches B. A links to B, redirects to B, and redirects within itself."""

    def setUp(self):
        self.rec_a, self.rec_b = Recorder(), Recorder()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for _ in range(64):
            b = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.rec_b, lambda p: html()))
            if b.server_port // 10 < 1024:
                b.server_close()
                continue
            try:
                a = ThreadingHTTPServer(("127.0.0.1", b.server_port // 10), make_handler(self.rec_a, self.route_a))
                break
            except OSError:
                b.server_close()
        else:
            self.skipTest("no free pair of loopback ports with a common prefix")  # pragma: no cover
        for srv in (a, b):
            stack.callback(srv.server_close)
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            stack.callback(t.join, 5)
            stack.callback(srv.shutdown)
        self.a = f"http://127.0.0.1:{a.server_port}"
        self.b = f"http://127.0.0.1:{b.server_port}"
        self.assertTrue(self.b.startswith(self.a), "fixture: B's origin must have A's origin as a string prefix")

    def route_a(self, path):
        if path == "/":
            return html("/page", self.b + "/linked", "/stay", "/leave", "/leave-abs")
        if path == "/stay":
            return redirect("/moved")  # same origin: followed, cookie kept
        if path == "/leave":
            return redirect(self.b + "/redirected")  # other origin: not followed
        if path == "/leave-abs":
            return redirect(self.b.replace("127.0.0.1", "localhost") + "/redirected-host")  # other host
        return html()

    def tmpdir(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return d.name

    def crawl(self, *extra):
        out = self.tmpdir()
        mod = load()
        argv = ["spider_mpa.py", self.a, out, "--cookie", COOKIE, "--delay", "0", *extra]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            mod.main()
        with open(os.path.join(out, "links.txt")) as fh:
            return set(fh.read().split("\n"))

    def test_session_cookie_never_reaches_another_origin(self):
        self.crawl()
        self.assertEqual(self.rec_b.snapshot(), [], "the other origin received requests (and the session cookie)")

    def test_same_origin_crawl_and_redirect_still_work(self):
        links = self.crawl()
        paths = {p for p, _ in self.rec_a.snapshot()}
        for p in ("/", "/page", "/stay", "/moved"):
            self.assertIn(p, paths)
        for p, cookie in self.rec_a.snapshot():
            self.assertEqual(cookie, COOKIE, f"same-origin request {p} without the session cookie")
        self.assertIn("/page", links)
        self.assertIn("/stay", links)  # fetched through its same-origin redirect
        self.assertNotIn("/leave", links)  # its redirect left the origin: not fetched
        self.assertFalse(any("127.0.0.1" in l or "localhost" in l for l in links), links)

    def test_without_cookie_no_header_sent(self):
        out = self.tmpdir()
        mod = load()
        with mock.patch.object(sys, "argv", ["spider_mpa.py", self.a, out, "--delay", "0"]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            mod.main()
        self.assertEqual(self.rec_b.snapshot(), [])
        self.assertTrue(all(c is None for _, c in self.rec_a.snapshot()))

    def test_bad_base_is_refused(self):
        mod = load()
        for base in ("file:///etc/hostname", "ftp://app.example/", "http://app.example:bad/"):
            with self.subTest(base=base), mock.patch.object(sys, "argv", ["spider_mpa.py", base, "/nonexistent-out"]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                mod.main()
            self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
