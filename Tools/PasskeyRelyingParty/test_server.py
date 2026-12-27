"""HTTP challenge routing only; the native verifier has separate crypto checks."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

import server


class ChallengeRoutingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        verifier = Path(self.directory.name) / "routing-only-verifier"
        verifier.write_text('''#!/usr/bin/env python3
import json,sys
if "--fixture-public-key" in sys.argv:
    print("PUBLIC-FIXTURE")
else:
    request=json.load(sys.stdin)
    if request["kind"]=="assert" and request["publicKey"]!="PUBLIC-"+request["id"]:
        sys.exit(1)
    if request.get("userHandle") and request["userHandle"]!=request["expectedUserHandle"]:
        sys.exit(1)
    print(json.dumps({"id":request["id"],"publicKey":"PUBLIC-"+request["id"],"signCount":0}))
''')
        verifier.chmod(0o700)
        self.fixture = server.FixtureServer(0, verifier, None, account="generated-distinct-control")
        self.worker = threading.Thread(target=self.fixture.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.close)

    def close(self):
        self.fixture.shutdown()
        self.fixture.server_close()
        self.worker.join(timeout=2)

    def request(self, method, path, payload=None):
        connection = http.client.HTTPConnection("localhost", self.fixture.server_port, timeout=3)
        try:
            connection.request(method, path, json.dumps(payload) if payload else None,
                               {"Origin": self.fixture.origin})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def options(self, kind):
        status, options = self.request("GET", "/options/" + kind)
        self.assertEqual(status, 200)
        return options

    def finish(self, options, identifier, user_handle=None):
        return self.request("POST", "/finish", {"challenge": options["challenge"],
                                                  "id": identifier, "clientDataJSON": "ROUTING-ONLY",
                                                  "userHandle": user_handle})

    def register(self, identifier):
        options = self.options("register")
        self.assertIsNone(options["credentialID"], "Creation must not inherit an old allow-list")
        self.assertEqual(self.finish(options, identifier)[0], 200)

    def test_second_registration_accepts_a_new_id_and_assertion_uses_its_key(self):
        self.register("native-created")
        self.register("official-created")
        assertion = self.options("assert")
        self.assertEqual(assertion["credentialID"], "official-created")
        self.assertEqual(self.finish(assertion, "official-created")[0], 200)

    def test_assertion_keeps_exact_id_binding_and_nonce_is_consumed_once(self):
        self.register("selected")
        assertion = self.options("assert")
        self.assertEqual(self.finish(assertion, "other")[0], 400)
        self.assertEqual(self.finish(assertion, "selected")[0], 400)
        assertion = self.options("assert")
        self.assertEqual(self.finish(assertion, "selected")[0], 200)
        self.assertEqual(self.finish(assertion, "selected")[0], 400)

    def test_distinct_registration_account_keeps_handle_binding_and_reference_vector(self):
        creation = self.options("register")
        self.assertEqual(creation["user"], "generated-distinct-control")
        self.assertNotEqual(creation["userHandle"], server.FIXTURE_HANDLE)
        self.assertEqual(self.finish(creation, "distinct")[0], 200)
        assertion = self.options("assert")
        self.assertEqual(assertion["userHandle"], creation["userHandle"])
        self.assertEqual(self.finish(assertion, "distinct", server.FIXTURE_HANDLE)[0], 400)
        self.assertEqual(self.finish(self.options("assert"), "distinct", creation["userHandle"])[0], 200)
        reference = self.options("transferred")
        self.assertEqual(reference["user"], server.USER)
        self.assertEqual(reference["userHandle"], server.FIXTURE_HANDLE)


if __name__ == "__main__":
    unittest.main()
