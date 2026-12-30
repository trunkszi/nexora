"""Live loopback fixtures for gateway qualification."""

import contextlib
import functools
import http.server
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

import ledger

SUITE = "dns_pool_gateway_resilience"
LOCAL = "127.0.0.1"


@functools.cache
def driver():
    target = "gateway_resilience_driver"
    return ledger.build("clang-release", target) / "bin" / target


def run(*args):
    delta = int(subprocess.check_output([driver(), *map(str, args)], timeout=20))
    if delta:
        raise ValueError(f"descriptor delta {delta}")
    return delta


@contextlib.contextmanager
def serving(server):
    with server:
        worker = threading.Thread(target=server.serve_forever, args=(0.02,))
        worker.start()
        try:
            yield (
                server.server_port
                if hasattr(server, "server_port")
                else server.server_address[1]
            )
        finally:
            server.shutdown()
            worker.join()


def dns(ctx):
    events = []

    def answer(query, tcp):
        end = query.index(0, 12) + 5
        name = query[13 : 13 + query[12]]
        kind = int.from_bytes(query[end - 4 : end - 2], "big")
        events.append((name, kind, tcp))
        if name in (b"silent", b"shutdown", b"cancel"):
            return None
        if (name, kind) in ((b"late-a", 1), (b"late-aaaa", 28)):
            time.sleep(0.03)
        truncated = name == b"truncated" and not tcp
        addresses = ["127.0.0.1"] if kind == 1 else ["::1"]
        if name == b"dead":
            addresses = [LOCAL, "127.0.0.2"] if kind == 1 else []
        if truncated or name == b"empty":
            addresses = []
        flags = 0x8780 if truncated else 0x8580
        result = (
            query[:2]
            + struct.pack("!5H", flags, 1, len(addresses), 0, 0)
            + query[12:end]
        )
        for address in addresses:
            value = socket.inet_pton(
                socket.AF_INET if kind == 1 else socket.AF_INET6, address
            )
            result += struct.pack("!HHHIH", 0xC00C, kind, 1, 1, len(value)) + value
        return result

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            if reply := answer(data, False):
                sock.sendto(reply, self.client_address)

    class TCP(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            while size := self.rfile.read(2):
                data = self.rfile.read(int.from_bytes(size, "big"))
                if reply := answer(data, True):
                    self.wfile.write(struct.pack("!H", len(reply)) + reply)

    with (
        serving(socketserver.ThreadingUDPServer((LOCAL, 0), UDP)) as port,
        serving(socketserver.ThreadingTCPServer((LOCAL, port), TCP)),
        socket.socket() as dead,
        socket.socket() as live,
    ):
        dead.bind((LOCAL, 0))
        live.bind(("127.0.0.2", dead.getsockname()[1]))
        live.listen()
        live.settimeout(1)
        delta = run("dns", port, live.getsockname()[1])
        live.accept()[0].close()
    for kind in (1, 28):
        if (b"truncated", kind, True) not in events or events.count(
            (b"ttl", kind, False)
        ) < 2:
            raise ValueError(events)
    return {
        "scenarios": len(ctx.parameters["dns_scenarios"]),
        "failures": 0,
        "fd_delta": delta,
    }


def control(accepted, caught, violation):
    if not accepted or not caught:
        raise ValueError(f"control failed: baseline={accepted}, caught={caught}")
    return {"baseline_accepted": 1, "mutants_rejected": 1, "violation": violation}


def redirects(ctx, negative=False):
    seen = []
    sent = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/target":
                seen.append(
                    (
                        self.command,
                        any(
                            self.headers.get(k)
                            for k in ("authorization", "proxy-authorization", "cookie")
                        ),
                    )
                )
                self.send_response(200)
            else:
                sent.append(
                    {
                        k
                        for k in ("authorization", "proxy-authorization", "cookie")
                        if self.headers.get(k)
                    }
                )
                self.send_response(303 if self.path in ("/post", "/head") else 307)
                self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_HEAD = do_GET

    with (
        tempfile.TemporaryDirectory(dir=ctx.out_dir) as tmp,
        serving(http.server.ThreadingHTTPServer((LOCAL, 0), Handler)) as dest,
        serving(http.server.ThreadingHTTPServer((LOCAL, 0), Handler)) as origin,
    ):
        target = f"http://{LOCAL}:{dest}/target"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "key",
                "-out",
                "cert",
                "-subj",
                "/CN=localhost",
            ],
            cwd=tmp,
            check=True,
            stderr=subprocess.DEVNULL,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(tmp + "/cert", tmp + "/key")
        secure = http.server.ThreadingHTTPServer((LOCAL, 0), Handler)
        secure.socket = tls.wrap_socket(secure.socket, server_side=True)
        with serving(secure) as port:
            url = f"https://{LOCAL}:{port}/downgrade"
            run("redirect", url, "downgrade")
            followed = len(seen)
            if negative:
                run("redirect", url, "downgrade", target)
                return control(
                    followed == 0, len(seen) == 1, "https_downgrade_followed"
                )
        for case in ctx.parameters["redirect_scenarios"][1:]:
            kind = case.removeprefix("see_other_")
            run("redirect", f"http://{LOCAL}:{origin}/{kind}", kind)
            expected = {"post": "GET", "head": "HEAD"}.get(kind, "POST")
            if (
                len(sent) != len(seen) + 1
                or seen[-1][0] != expected
                or len(sent[-1]) != 3
            ):
                raise ValueError((case, seen))
    return {
        "scenarios": len(seen) + 1,
        "failures": 0,
        "exposed_credentials": sum(item[1] for item in seen),
        "followed_downgrades": followed,
        "fd_delta": 0,
    }


def peers(count, mutant=False):
    get = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes.fromhex("000000040000000000")
    headers = b"\x83\x86\x84\x01\x09localhost"
    large = (
        preface
        + len(headers).to_bytes(3, "big")
        + bytes.fromhex("010400000001")
        + headers
        + bytes.fromhex("000021000100000001")
        + b"x" * 33
    )
    bad = [
        get,
        b"broken\r\n\r\n",
        preface + bytes.fromhex("000000060000000000"),
        large,
        None,
        b"",
    ]
    if mutant:
        bad = bad[:1]
    args = [driver(), "serve", str(count + len(bad))] + (["mutate"] if mutant else [])
    with subprocess.Popen(args, stdout=subprocess.PIPE) as proc:
        try:
            port = int(proc.stdout.readline())
            successes = 0
            for index in range(count):
                if index < len(bad):
                    with socket.create_connection((LOCAL, port), 3) as peer:
                        if bad[index] is None:
                            peer.setsockopt(
                                socket.SOL_SOCKET,
                                socket.SO_LINGER,
                                struct.pack("ii", 1, 0),
                            )
                        else:
                            peer.sendall(bad[index])
                            if not bad[index]:
                                time.sleep(0.4)
                try:
                    with socket.create_connection((LOCAL, port), 4) as sock:
                        sock.sendall(get)
                        with sock.makefile("rb") as response:
                            successes += response.read().startswith(b"HTTP/1.1 200 ")
                except (ConnectionRefusedError, ConnectionResetError):
                    if not mutant:
                        raise
            if proc.wait(timeout=5) != 0 or int(proc.stdout.readline()) != 0:
                raise ValueError("server failure or descriptor leak")
            return {
                "bad_peers": len(bad),
                "healthy_requests": count,
                "healthy_failures": count - successes,
                "fd_delta": 0,
            }
        finally:
            if proc.poll() is None:
                proc.kill()


def isolation_control(_):
    return control(
        peers(6)["healthy_failures"] == 0,
        peers(1, True)["healthy_failures"] == 1,
        "healthy_peer_dropped",
    )


if __name__ == "__main__":
    cases = {
        "dns_dual_stack": dns,
        "origin_pool": lambda _: {
            "scenarios": 6,
            "origins": 33,
            "failures": 0,
            "fd_delta": run("pool"),
        },
        "redirect_security": redirects,
        "server_isolation": lambda ctx: peers(100 if ctx.mode == "quick" else 1000),
        "responder_lifecycle": lambda _: {
            "scenarios": 4,
            "failures": 0,
            "fd_delta": run("responder"),
        },
        "neg_redirect_https_downgrade": lambda ctx: redirects(ctx, True),
        "neg_bad_peer_aborts_server": isolation_control,
    }
    raise SystemExit(
        ledger.suite_main(SUITE, {SUITE + "." + k: v for k, v in cases.items()})
    )
