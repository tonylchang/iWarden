"""Fixture safety/fault controls, not native app or official-client acceptance."""
import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest

import server


class Backend(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        body = json.dumps({"environment": {"api": server.NATIVE_ORIGIN + "/api",
                                         "notifications": "ws://localhost:61825/notifications"},
                           "unchanged": "https://example.test/"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.payloads.append(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.send_response(getattr(self.server, "post_status", 200))
        self.send_header("Content-Length", "0")
        self.end_headers()


@contextlib.contextmanager
def serving(http_server):
    worker = threading.Thread(target=http_server.serve_forever, daemon=True)
    worker.start()
    try:
        yield http_server
    finally:
        http_server.shutdown()
        http_server.server_close()
        worker.join(timeout=3)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.events = server.Events(self.root / "events.json")
        self.stop = threading.Event()
        self.addCleanup(self.stop.set)
        self.backend = self.enterContext(serving(ThreadingHTTPServer(("127.0.0.1", 0), Backend)))
        self.backend.payloads = []
        self.relay = self.enterContext(serving(server.Relay(
            0, self.backend.server_port, self.events, self.stop)))

    def request(self, method, path, body=None, headers=None, relay=None, context=None):
        relay = relay or self.relay
        if context:
            connection = http.client.HTTPSConnection("localhost", relay.server_port, context=context, timeout=3)
        else:
            connection = http.client.HTTPConnection("localhost", relay.server_port, timeout=3)
        try:
            connection.request(method, path, body, {"Host": f"localhost:{relay.server_port}", **(headers or {})})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_config_advertises_only_its_own_transport_origin(self):
        status, body = self.request("GET", "/api/config")
        self.assertEqual(status, 200)
        config = json.loads(body)
        self.assertEqual(config["environment"]["api"], self.relay.origin + "/api")
        self.assertEqual(config["unchanged"], "https://example.test/")
        self.assertEqual(config["environment"]["notifications"], self.relay.origin.replace("http:", "ws:") + "/notifications")
        secure = server.rewrite_config({"environment": {"notifications": "ws://localhost:61825/notifications"}},
                                       "https://localhost:4443")
        self.assertEqual(secure["environment"]["notifications"], "wss://localhost:4443/notifications")

    def test_rotation_fault_is_opt_in_success_only_and_does_not_drop_other_operations(self):
        path = "/api/accounts/key-management/rotate-user-account-keys"
        marker = "/__iwarden_fixture__/rotation-scratch"
        self.assertEqual(self.request("GET", marker)[0], 404)
        self.assertEqual(self.request("POST", path, b"GENERATED normal control")[0], 200)
        self.relay.drop_rotation_response = True
        self.assertEqual(json.loads(self.request("GET", marker)[1]), {"mode": "generated-rotation-scratch"})
        self.assertEqual(self.request("POST", marker)[0], 404)
        self.backend.post_status = 400
        self.assertEqual(self.request("POST", path, b"GENERATED rejected control")[0], 400)
        self.backend.post_status = 200
        with self.assertRaises(http.client.RemoteDisconnected):
            self.request("POST", path, b"GENERATED scratch rotation")
        self.assertEqual(self.backend.payloads[-1], b"GENERATED scratch rotation")
        self.assertEqual(self.request("POST", "/api/ciphers", b"GENERATED other operation")[0], 200)
        events = (self.root / "events.json").read_text()
        self.assertNotIn("GENERATED", events)
        self.assertEqual([(event["kind"], event.get("status")) for event in json.loads(events)], [
            ("rotation-backend-response", 400), ("rotation-backend-response", 200),
            ("rotation-acknowledgment-dropped", None)])

    def test_rejects_foreign_host_absolute_targets_and_ambiguous_framing(self):
        for path, headers, expected in [
            ("/api/config", {"Host": "attacker.test"}, 421),
            ("http://attacker.test/", {}, 400),
            ("//attacker.test/", {}, 400),
            ("/api/ciphers/import", {"Transfer-Encoding": "chunked"}, 400),
            ("/api/ciphers/import", {"Content-Length": str(server.MAX_BODY + 1)}, 413),
        ]:
            with self.subTest(path=path, headers=headers):
                self.assertEqual(self.request("POST", path, headers=headers)[0], expected)
        self.assertEqual(self.backend.payloads, [])

    def test_duplicate_content_lengths_rejected_before_backend_write(self):
        connection = http.client.HTTPConnection("localhost", self.relay.server_port, timeout=3)
        self.addCleanup(connection.close)
        connection.putrequest("POST", "/api/ciphers/import")
        connection.putheader("Content-Length", "0")
        connection.putheader("Content-Length", "1")
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 400)
        self.assertEqual(self.backend.payloads, [])

    def test_hold_occurs_after_backend_commit_and_records_no_request_data(self):
        self.relay.hold_seconds = 5
        done, result = threading.Event(), []
        def send():
            result.append(self.request("POST", "/api/ciphers/import", b"PUBLIC GENERATED BODY",
                                       {"Authorization": "Bearer GENERATED TOKEN"}))
            done.set()
        worker = threading.Thread(target=send, daemon=True)
        worker.start()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with self.events.lock:
                held = any(e["kind"] == "import-acknowledgment-held" for e in self.events.values)
            if held:
                break
            done.wait(0.01)
        self.assertTrue(held)
        self.assertEqual(self.backend.payloads, [b"PUBLIC GENERATED BODY"])
        self.assertFalse(done.is_set(), "Client must still be waiting after backend success")
        self.stop.set()
        worker.join(timeout=2)
        self.assertTrue(done.is_set())
        self.assertEqual(result, [(200, b"")])
        events = (self.root / "events.json").read_text()
        self.assertNotIn("GENERATED", events)
        self.assertEqual([event["kind"] for event in json.loads(events)], [
            "import-backend-response", "import-acknowledgment-held", "import-acknowledgment-released"])

    def test_cipher_hold_occurs_after_backend_write_without_logging_secrets(self):
        self.relay.hold_write_seconds = 5
        done = threading.Event()
        def send():
            self.request("POST", "/api/ciphers", b"GENERATED ENCRYPTED INTENT",
                         {"Authorization": "Bearer GENERATED TOKEN"})
            done.set()
        worker = threading.Thread(target=send, daemon=True)
        worker.start()
        deadline = time.monotonic() + 2
        held = False
        while time.monotonic() < deadline:
            with self.events.lock:
                held = any(e["kind"] == "cipher-acknowledgment-held" for e in self.events.values)
            if held: break
            done.wait(0.01)
        self.assertTrue(held)
        self.assertEqual(self.backend.payloads, [b"GENERATED ENCRYPTED INTENT"])
        self.assertFalse(done.is_set())
        self.stop.set()
        worker.join(timeout=2)
        self.assertTrue(done.is_set())
        self.assertNotIn("GENERATED", (self.root / "events.json").read_text())

    def test_cipher_drop_proves_backend_write_before_losing_confirmation(self):
        self.relay.drop_write_response = True
        with self.assertRaises(http.client.RemoteDisconnected):
            self.request("POST", "/api/ciphers", b"PUBLIC GENERATED CONTROL")
        self.assertEqual(self.backend.payloads, [b"PUBLIC GENERATED CONTROL"])
        events = (self.root / "events.json").read_text()
        self.assertEqual([e["kind"] for e in json.loads(events)], [
            "cipher-backend-response", "cipher-acknowledgment-dropped"])
        self.assertNotIn("GENERATED", events)

    def test_push_endpoint_is_explicitly_unavailable(self):
        self.assertEqual(self.request("POST", "/notifications/hub/negotiate")[0], 503)
        self.assertEqual(self.backend.payloads, [])

    def test_tls_requires_explicit_client_ca_and_rewrites_https_config(self):
        server.certificates(self.root)
        relay = self.enterContext(serving(server.Relay(
            0, self.backend.server_port, self.events, self.stop, tls=self.root)))
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.request("GET", "/api/config", relay=relay, context=ssl.create_default_context())
        context = ssl.create_default_context(cafile=self.root / "ca.pem")
        status, body = self.request("GET", "/api/config", relay=relay, context=context)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["environment"]["api"], relay.origin + "/api")


class BackupTests(unittest.TestCase):
    def test_only_generated_accounts_can_be_recovered_and_source_is_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.sqlite3"
            with sqlite3.connect(source) as database:
                database.executescript("CREATE TABLE users(email TEXT); CREATE TABLE ciphers(id TEXT);")
                database.executemany("INSERT INTO users VALUES (?)", [(e,) for e in server.ACCOUNTS])
                database.execute("INSERT INTO ciphers VALUES ('fixture')")
            original = source.read_bytes()
            result = server.snapshot(source, root / "copy.sqlite3")
            self.assertEqual(result["totalItems"], 1)
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual((root / "copy.sqlite3").stat().st_mode & 0o777, 0o600)
            with sqlite3.connect(source) as database:
                database.execute("INSERT INTO users VALUES ('outside-generated-fixture@example.test')")
            with self.assertRaisesRegex(ValueError, "Refusing"):
                server.snapshot(source, root / "rejected.sqlite3")
            self.assertFalse((root / "rejected.sqlite3").exists())


if __name__ == "__main__":
    unittest.main()
