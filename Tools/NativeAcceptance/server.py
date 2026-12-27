#!/usr/bin/env python3
"""Developer-only recovery/HTTPS/fault fixture. Never touches browser/system trust."""
from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import ssl
import socket
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IMAGE = "vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f"
NATIVE_ORIGIN = "http://localhost:61825"
ACCOUNTS = {"native-one@iwarden.test", "native-two@iwarden.test"}
MAX_BODY = 2 * 1024 * 1024
HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailer", "transfer-encoding", "upgrade", "content-length"}


def write_json(path: Path, value) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.chmod(0o600)
    temporary.replace(path)


def snapshot(source: Path, destination: Path) -> dict:
    """Only accept the exact generated accounts; use SQLite's consistent backup API."""
    with sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True) as database:
        if database.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Fixture database integrity check failed")
        emails = [row[0] for row in database.execute("SELECT email FROM users")]
        if len(emails) != 2 or set(emails) != ACCOUNTS:
            raise ValueError("Refusing a database outside the two generated acceptance accounts")
        count = database.execute("SELECT count(*) FROM ciphers").fetchone()[0]
        with sqlite3.connect(destination) as copy:
            database.backup(copy)
    destination.chmod(0o600)
    return {"integrityCheck": "ok", "generatedAccounts": 2, "totalItems": count}


def certificates(root: Path) -> None:
    """Generate trust material, without importing it into any trust store."""
    commands = [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
         "-subj", "/CN=iWarden Generated Acceptance CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-addext", "subjectKeyIdentifier=hash",
         "-keyout", "ca-key.pem", "-out", "ca.pem"],
        ["req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", "/CN=localhost",
         "-keyout", "server-key.pem", "-out", "server.csr"],
        ["x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca-key.pem",
         "-CAcreateserial", "-out", "server.pem", "-days", "2", "-sha256",
         "-extfile", "server.ext"],
    ]
    (root / "server.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    for command in commands:
        subprocess.run(["openssl", *command], cwd=root, check=True, capture_output=True)
    for name in ("ca-key.pem", "server-key.pem"):
        (root / name).chmod(0o600)


class Events:
    def __init__(self, path: Path):
        self.path, self.values, self.lock = path, [], threading.Lock()

    def record(self, kind: str, **fields) -> None:
        # Callers supply fixed labels/counts only, never request data or URLs.
        with self.lock:
            self.values.append({"kind": kind, "time": int(time.time()), **fields})
            write_json(self.path, self.values)


def rewrite_config(value, origin: str):
    if isinstance(value, dict):
        return {key: rewrite_config(item, origin) for key, item in value.items()}
    if isinstance(value, list):
        return [rewrite_config(item, origin) for item in value]
    if isinstance(value, str):
        for old, new in ((NATIVE_ORIGIN, origin),
                         (NATIVE_ORIGIN.replace("http:", "ws:"),
                          origin.replace("https:", "wss:").replace("http:", "ws:"))):
            if value == old or value.startswith(old + "/"):
                return new + value[len(old):]
    return value


class Relay(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, upstream_port: int, events: Events,
                 stop: threading.Event, hold_seconds: float = 0, tls: Path | None = None,
                 hold_write_seconds: float = 0, drop_write_response: bool = False,
                 drop_rotation_response: bool = False):
        super().__init__(("127.0.0.1", port), Handler)
        self.upstream_port, self.events, self.stop = upstream_port, events, stop
        self.hold_seconds = hold_seconds
        self.hold_write_seconds = hold_write_seconds
        self.drop_write_response = drop_write_response
        self.drop_rotation_response = drop_rotation_response
        self.origin = f"{'https' if tls else 'http'}://localhost:{self.server_port}"
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(tls / "server.pem", tls / "server-key.pem")
            self.socket = context.wrap_socket(self.socket, server_side=True)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(20)

    def log_message(self, *_):
        pass  # No paths, headers, credentials, payloads or backend errors in logs.

    def do_GET(self):
        self.relay()

    do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do_HEAD = do_GET

    def relay(self):
        expected = f"localhost:{self.server.server_port}"
        if self.headers.get_all("Host") != [expected]:
            self.send_error(421)
            return
        # BaseHTTPRequestHandler normalizes leading // before dispatch.
        target = self.requestline.split()[1]
        if not target.startswith("/") or target.startswith("//"):
            self.send_error(400)
            return
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
            self.send_error(400)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > MAX_BODY:
                self.send_error(413)
                return
            payload = self.rfile.read(length)
            if len(payload) != length:
                self.send_error(400)
                return
            path = self.path.split("?", 1)[0]
            if path == "/__iwarden_fixture__/rotation-scratch":
                # An opt-in live test must identify this expendable fork
                # BEFORE authenticating or mutating the generated account.
                allowed = self.command == "GET" and self.server.drop_rotation_response
                body = b'{"mode":"generated-rotation-scratch"}' if allowed else b""
                self.send_response(200 if allowed else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path.startswith("/notifications/hub"):
                # This bounded HTTP fixture deliberately requires manual sync.
                self.send_error(503)
                return
            upstream = http.client.HTTPConnection("127.0.0.1", self.server.upstream_port, timeout=20)
            try:
                headers = {key: value for key, value in self.headers.items()
                           if key.lower() not in HOP_HEADERS | {"host", "accept-encoding"}}
                headers["Host"] = f"localhost:{self.server.upstream_port}"
                upstream.request(self.command, self.path, payload, headers)
                response = upstream.getresponse()
                body = response.read(MAX_BODY + 1)
                if len(body) > MAX_BODY:
                    raise ValueError("Backend response exceeds fixture limit")
                response_headers = response.getheaders()
                if path == "/api/config" and response.status == 200 and self.command != "HEAD":
                    body = json.dumps(rewrite_config(json.loads(body), self.server.origin)).encode()
                    response_headers = [(k, v) for k, v in response_headers
                                        if k.lower() not in {"content-encoding", "etag"}]
                if self.command == "POST" and path == "/api/ciphers/import":
                    self.server.events.record("import-backend-response", status=response.status)
                    if 200 <= response.status < 300 and self.server.hold_seconds:
                        self.server.events.record("import-acknowledgment-held")
                        self.server.stop.wait(self.server.hold_seconds)
                        self.server.events.record("import-acknowledgment-released")
                if (self.server.hold_write_seconds or self.server.drop_write_response) and (
                    (self.command == "POST" and path == "/api/ciphers")
                    or (self.command in {"PUT", "DELETE"} and path.startswith("/api/ciphers/")
                        and len(path.split("/")) in {4, 5})
                ):
                    self.server.events.record("cipher-backend-response", status=response.status)
                    if 200 <= response.status < 300:
                        if self.server.drop_write_response:
                            self.server.events.record("cipher-acknowledgment-dropped")
                            self.close_connection = True
                            self.connection.shutdown(socket.SHUT_RDWR)
                            self.connection.close()
                            return
                        self.server.events.record("cipher-acknowledgment-held")
                        self.server.stop.wait(self.server.hold_write_seconds)
                        self.server.events.record("cipher-acknowledgment-released")
                if self.server.drop_rotation_response and self.command == "POST" and (
                    path == "/api/accounts/key-management/rotate-user-account-keys"
                ):
                    self.server.events.record("rotation-backend-response", status=response.status)
                    if 200 <= response.status < 300:
                        self.server.events.record("rotation-acknowledgment-dropped")
                        self.close_connection = True
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        return
                self.send_response(response.status)
                for key, value in response_headers:
                    if key.lower() not in HOP_HEADERS:
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            finally:
                upstream.close()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, ValueError, http.client.HTTPException):
            self.close_connection = True
            try:
                self.send_error(502)
            except OSError:
                pass


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout.strip()


def run(backup: Path, root: Path, hold_seconds: float, hold_write_seconds: float = 0,
        drop_write_response: bool = False, drop_rotation_response: bool = False):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    data = root / "data"
    data.mkdir(mode=0o700)
    counts = snapshot(backup / "db.sqlite3", data / "db.sqlite3")
    shutil.copyfile(backup / "rsa_key.pem", data / "rsa_key.pem")
    (data / "rsa_key.pem").chmod(0o600)
    certificates(root)
    events, stop = Events(root / "events.json"), threading.Event()
    name = "iwarden-native-" + uuid.uuid4().hex[:12]
    relays, threads = [], []
    started = False
    state = {"container": name, "image": IMAGE, "data": str(data), "running": False, **counts}
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    try:
        docker("run", "-d", "--name", name, "-p", "127.0.0.1::80", "-v", f"{data}:/data",
               "-e", f"DOMAIN={NATIVE_ORIGIN}", "-e", "I_REALLY_WANT_VOLATILE_STORAGE=true",
               "-e", "SIGNUPS_ALLOWED=true", "-e", "LOGIN_RATELIMIT_MAX_BURST=1000",
               "-e", "ADMIN_RATELIMIT_MAX_BURST=1000", "-e", "UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000", IMAGE)
        started = True
        port = int(docker("port", name, "80/tcp").split(":")[-1])
        ready = False
        for _ in range(100):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            try:
                connection.request("GET", "/alive")
                ready = connection.getresponse().status == 200
            except OSError:
                pass
            finally:
                connection.close()
            if ready or stop.wait(0.1):
                break
        if not ready:
            raise RuntimeError("Generated fixture backend did not become ready")
        relays.append(Relay(61825, port, events, stop, hold_seconds,
                            hold_write_seconds=hold_write_seconds, drop_write_response=drop_write_response,
                            drop_rotation_response=drop_rotation_response))
        relays.append(Relay(0, port, events, stop, tls=root))
        for relay in relays:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            threads.append(thread)
        state.update(running=True, nativeOrigin=relays[0].origin, httpsOrigin=relays[1].origin,
                     caCertificate=str(root / "ca.pem"), holdImportResponseSeconds=hold_seconds,
                     dropRotationResponse=drop_rotation_response)
        write_json(root / "state.json", state)
        print(json.dumps(state), flush=True)
        while not stop.wait(1):
            pass
    finally:
        stop.set()
        for relay in relays[:len(threads)]:
            relay.shutdown()
        for relay in relays:
            relay.server_close()
        for thread in threads:
            thread.join(timeout=3)
        if started:
            # Stop writes before taking a durable consistent snapshot. Keep the
            # stopped container/data if recovery fails, rather than discarding it.
            docker("stop", "--time", "10", name)
            recovery = root / "recovery"
            recovery.mkdir(mode=0o700)
            counts = snapshot(data / "db.sqlite3", recovery / "db.sqlite3")
            shutil.copyfile(data / "rsa_key.pem", recovery / "rsa_key.pem")
            (recovery / "rsa_key.pem").chmod(0o600)
            write_json(recovery / "recovery.json", {**counts, "image": IMAGE, "origin": NATIVE_ORIGIN})
            docker("rm", name)
            state.update(running=False, recovery=str(recovery), **counts)
        write_json(root / "state.json", state)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new private artifact directory")
    parser.add_argument("--hold-import-response", type=float, default=0,
                        help="hold a successful backend import acknowledgment, 0–120 seconds")
    parser.add_argument("--hold-write-response", type=float, default=0,
                        help="hold successful cipher write acknowledgments, 0–120 seconds")
    parser.add_argument("--drop-write-response", action="store_true",
                        help="close cipher write responses only AFTER successful backend commit")
    parser.add_argument("--drop-rotation-response", action="store_true",
                        help="DESTRUCTIVE scratch-copy check: lose a committed account-key rotation reply")
    args = parser.parse_args()
    if not 0 <= args.hold_import_response <= 120 or not 0 <= args.hold_write_response <= 120:
        parser.error("hold must be between zero and 120 seconds")
    os.umask(0o077)
    run(args.backup.resolve(), args.output.resolve(), args.hold_import_response,
        args.hold_write_response, args.drop_write_response, args.drop_rotation_response)
