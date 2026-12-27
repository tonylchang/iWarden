#!/usr/bin/env python3
"""Loopback-only generated-data WebAuthn test site; not a production RP.

Python serves HTTP/test assets. Verification uses the Swift/CryptoKit executable.
No passwords, private keys, browser response bodies, or personal vaults are logged.
"""
import argparse
import base64
import hashlib
import hmac
import json
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
USER = "iwarden-generated-fixture"
PASSWORD = "PUBLIC TEST FIXTURE ONLY — not a real password"
FIXTURE_HANDLE = base64.urlsafe_b64encode(b"iwarden-native-fixture-user-v1").decode().rstrip("=")


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class FixtureServer(HTTPServer):
    def __init__(self, port, verifier, report, account=USER):
        if not account or len(account.encode()) > 64:
            raise ValueError("Generated account label must contain 1–64 UTF-8 bytes")
        super().__init__(("127.0.0.1", port), Handler)
        self.origin = "http://localhost:" + str(self.server_port)
        self.verifier, self.report = verifier, report
        self.nonces, self.registered = {}, None
        self.events = []
        self.account = account
        self.user_handle = (FIXTURE_HANDLE if account == USER else
                            b64(hashlib.sha256(b"iwarden-generated-account:" + account.encode()).digest()))
        key = subprocess.check_output([str(verifier), "--fixture-public-key"], text=True).strip()
        self.fixture = {"id": b64(b"iwarden-native-fixture-key-v1"), "publicKey": key, "signCount": 0}

    def event(self, kind, accepted):
        self.events.append({"kind": kind, "verified": accepted, "time": int(time.time())})
        if self.report:
            self.report.write_text(json.dumps({"origin": self.origin, "events": self.events}, indent=2) + "\n")


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def send(self, status, content, content_type="application/json"):
        if not isinstance(content, bytes):
            content = json.dumps(content).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(content)

    def allowed_host(self):
        return self.headers.get("Host") == "localhost:" + str(self.server.server_port)

    def do_GET(self):
        if not self.allowed_host():
            return self.send(403, {"error": "Use the printed localhost origin"})
        if self.path in {"/", "/client.js"}:
            path = HERE / ("index.html" if self.path == "/" else "client.js")
            return self.send(200, path.read_bytes(), "text/html; charset=utf-8" if self.path == "/" else "text/javascript")
        if self.path == "/status":
            return self.send(200, {"origin": self.server.origin, "events": self.server.events})
        kind = self.path.removeprefix("/options/")
        if not self.path.startswith("/options/") or kind not in {"register", "assert", "transferred", "login"}:
            return self.send(404, {"error": "Unknown fixture operation"})
        # A new registration is not an assertion of the previously registered
        # ID. Keep binding only assertion challenges to their chosen key.
        credential = (self.server.fixture if kind == "transferred" else
                      self.server.registered if kind == "assert" else None)
        if kind == "assert" and credential is None:
            return self.send(409, {"error": "Create a test passkey first"})
        self.server.nonces = {key: value for key, value in self.server.nonces.items() if value[0] > time.monotonic()}
        if len(self.server.nonces) >= 16:
            return self.send(429, {"error": "Too many pending fixture requests"})
        challenge = b64(secrets.token_bytes(32))
        self.server.nonces[challenge] = (time.monotonic() + 120, kind, credential.copy() if credential else None)
        reference = kind in {"transferred", "login"}
        self.send(200, {"challenge": challenge, "rpID": "localhost", "user": USER if reference else self.server.account,
                        "userHandle": FIXTURE_HANDLE if reference else self.server.user_handle,
                        "credentialID": credential["id"] if credential else None})

    def do_POST(self):
        if not self.allowed_host() or self.headers.get("Origin") != self.server.origin:
            return self.send(403, {"error": "Fixture origin mismatch"})
        if self.path != "/finish":
            return self.send(404, {"error": "Unknown fixture operation"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 65_536:
                raise ValueError()
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError()
            nonce = self.server.nonces.pop(data.get("challenge"), None)
            if nonce is None or nonce[0] < time.monotonic():
                raise ValueError()
            _, kind, credential = nonce
            if kind == "login":
                accepted = (isinstance(data.get("username"), str) and isinstance(data.get("password"), str)
                            and hmac.compare_digest(data["username"].encode(), USER.encode())
                            and hmac.compare_digest(data["password"].encode(), PASSWORD.encode()))
                self.server.event(kind, accepted)
                return self.send(200 if accepted else 400, {"verified": accepted, "kind": kind})
            if credential is not None and data.get("id") != credential["id"]:
                raise ValueError()
            request = {key: data.get(key) for key in ["id", "clientDataJSON", "attestationObject",
                                                      "authenticatorData", "signature", "userHandle"]}
            request.update(kind="register" if kind == "register" else "assert", rpID="localhost",
                           challenge=data["challenge"], origin=self.server.origin,
                           expectedUserHandle=FIXTURE_HANDLE if kind == "transferred" else self.server.user_handle)
            if credential:
                request.update(publicKey=credential["publicKey"], previousCount=credential["signCount"])
            result = subprocess.run([str(self.server.verifier)], input=json.dumps(request), text=True,
                                    capture_output=True, timeout=5)
            if result.returncode:
                raise ValueError()
            verified = json.loads(result.stdout)
            if kind == "register":
                self.server.registered = verified
            elif kind == "assert":
                self.server.registered = verified
            else:
                self.server.fixture = verified
            self.server.event(kind, True)
            self.send(200, {"verified": True, "kind": kind})
        except (ValueError, TypeError, KeyError, subprocess.SubprocessError):
            self.server.event("rejected", False)
            self.send(400, {"verified": False, "error": "Fixture verification rejected"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--account", default=USER, help="public generated registration account label (1–64 UTF-8 bytes)")
    args = parser.parse_args()
    server = FixtureServer(args.port, args.verifier.resolve(), args.report, account=args.account)
    print(server.origin, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
