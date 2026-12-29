#!/usr/bin/env python3
"""Synthetic services of the #333 AC13 lab (docs/runbooks/ac13-lab.md). Standard library only; runs in the pinned
artex image's python3 inside the lab's --internal Docker networks. It never opens an outbound connection.

    labsrv.py ct NAMES_FILE CERT KEY ADDR synthetic CT provider: HTTPS (TLS 1.2 or later) on ADDR:443, answers every
                                          GET with NAMES_FILE (crt.sh JSON shape) and logs the query path
    labsrv.py open PORTS ADDRS            open lab host: listens on each lab address in ADDRS (comma list) and each port
                                          in PORTS; port 22 sends an SSH banner, any other port a minimal HTTP response
    labsrv.py count PORTS ADDRS           negative control: accepts and closes, printing one "CONNECT <port>" line per
                                          accepted connection (the harness counts them; zero is the expected result)
    labsrv.py ready KIND N                (on the host) reads a service's log on stdin; exit 0 only when its last
                                          "READY KIND ... on N address(es)" line names exactly N addresses (N >= 1)

Every server binds the container's own lab addresses only, never all interfaces. "READY" is printed once every socket
is bound; an address the container does not hold yet is retried for up to 60 s. An empty address or port list is
refused (exit 1, no READY): a listener on nothing would look ready and make every probe of it a silent miss.
"""
import http.server
import pathlib
import re
import socket
import ssl
import sys
import threading
import time

BANNER = b"SSH-2.0-ac13lab-synthetic\r\n"
HTTP = b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: 38\r\nConnection: close\r\n\r\n<html><title>ac13lab</title></html>\r\n"


def bind(addr, port):
    """A listening socket on addr:port. The secondary addresses are added by another container of the same network
    namespace, so an address that is not there yet (EADDRNOTAVAIL) is retried for up to 60 s."""
    deadline = time.monotonic() + 60
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((addr, port))
            s.listen(512)  # the kernel completes handshakes from the backlog: a busy accept loop never looks closed
            return s
        except OSError:
            s.close()
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def ct(names, cert, key, addr):
    body = pathlib.Path(names).read_bytes()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            print("CT", self.path, flush=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer((addr, 443), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("READY ct", flush=True)
    srv.serve_forever()


def serve(s, port, handler):
    while True:
        c, _ = s.accept()
        threading.Thread(target=handler, args=(c, port), daemon=True).start()


def answer(c, port):
    try:
        c.settimeout(10)
        if port == 22:
            c.sendall(BANNER)
        else:
            try:
                c.recv(4096)
            except OSError:
                pass
            c.sendall(HTTP)
    except OSError:
        pass
    finally:
        c.close()


def count(c, port):
    print("CONNECT", port, flush=True)
    c.close()


def ready_addresses(text, kind):
    """The address count of the last "READY <kind> <ports> on <n> address(es)" line in text, or None."""
    n = None
    for line in text.splitlines():
        m = re.search(r"\bREADY %s \S+ on (\d+) address\(es\)" % re.escape(kind), line)
        if m:
            n = int(m.group(1))
    return n


def main(argv):
    if len(argv) == 6 and argv[1] == "ct":
        ct(argv[2], argv[3], argv[4], argv[5])
    elif len(argv) == 4 and argv[1] in ("open", "count"):
        ports = [int(p) for p in argv[2].split(",") if p]
        addrs = [a for a in argv[3].split(",") if a]
        if not ports or not addrs:
            sys.exit("labsrv.py %s: no lab %s given; refusing to report READY" % (argv[1], "port" if not ports else "address"))
        h = answer if argv[1] == "open" else count
        socks = [(bind(a, p), p) for a in addrs for p in ports]
        for s, p in socks:
            threading.Thread(target=serve, args=(s, p, h), daemon=True).start()
        print("READY", argv[1], ",".join(map(str, ports)), "on", len(addrs), "address(es)", flush=True)
        threading.Event().wait()
    elif len(argv) == 4 and argv[1] == "ready" and argv[2] in ("open", "count") and argv[3].isdigit():
        want, got = int(argv[3]), ready_addresses(sys.stdin.read(), argv[2])
        if want < 1 or got != want:
            sys.exit("labsrv.py ready: %s listener reports %s address(es), expected %d" % (argv[2], got, want))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
