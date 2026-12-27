#!/usr/bin/env python3
"""Registers fixture accounts on a local Vaultwarden and seeds a vault item.

This is an independent reference implementation of the Bitwarden client
crypto (Python hashlib/hmac + the openssl CLI, argon2-cffi for Argon2id) so
the Swift client in this repo can prove interoperability by logging into
accounts it did not create and decrypting data it did not encrypt.

Idempotent: reruns log in instead of re-registering and skip seeding when the
fixture item already exists.

Usage:
    python3 setup_vaultwarden_fixtures.py [base_url]     # default http://localhost:8888

Start the server first (relaxed login rate limits so integration tests can
authenticate repeatedly):
    docker run -d --name iwarden-vaultwarden -e SIGNUPS_ALLOWED=true \
        -e LOGIN_RATELIMIT_MAX_BURST=100 -e ADMIN_RATELIMIT_MAX_BURST=100 \
        -v iwarden-vaultwarden-data:/data -p 8888:80 vaultwarden/server:latest

The Argon2id account requires argon2-cffi; without it that account is skipped.
"""

# Keep annotations lazy (PEP 563) so the `X | None` hints below don't evaluate
# at runtime — lets the script run on the stock Python 3.9 that ships with
# macOS, not just 3.10+.
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8888"

PASSWORD = "fixture master password 2026!"
ITEM = {
    "name": "iWarden Fixture Login",
    "username": "fixture-user",
    "password": "item password: correct horse battery staple",
    "uri": "https://fixtures.iwarden.test/login",
    "notes": "Seeded by scripts/setup_vaultwarden_fixtures.py",
}
FOLDER_NAME = "Fixture Folder"
TOTP_ITEM = {
    "name": "iWarden TOTP Login",
    "username": "totp-user",
    "password": "totp item password",
    "totp": "JBSWY3DPEHPK3PXP",
}
CARD_ITEM = {
    "name": "iWarden Fixture Card",
    "cardholderName": "Fixture Holder",
    "brand": "Visa",
    "number": "4111111111111111",
    "expMonth": "12",
    "expYear": "2030",
    "code": "123",
}
# A login carrying one of every custom-field type. The boolean (type 2) and
# linked (type 3) fields cannot be created inside iWarden, so this fixture is
# the only way to exercise their display and edit-time preservation (Round 3
# case C.5). Field tuple: (name, value, type, linkedId). Types: 0 text,
# 1 hidden, 2 boolean, 3 linked. linkedId 100 = login username, 101 = password.
FIELDS_ITEM = {
    "name": "iWarden Fixture Fields",
    "username": "fields-user",
    "password": "fields item password",
    "fields": [
        ("Text Field", "visible text value", 0, None),
        ("Hidden Field", "hidden secret value", 1, None),
        ("Boolean Field", "true", 2, None),
        ("Linked Username", None, 3, 100),
    ],
}
NOTE_ITEM = {
    "name": "iWarden Fixture Note",
    "notes": "A fixture secure note with a couple of lines.\nSecond line.",
}
IDENTITY_ITEM = {
    "name": "iWarden Fixture Identity",
    "firstName": "Fixture",
    "lastName": "User",
    "email": "fixture-identity@iwarden.test",
    "city": "San Francisco",
}
FAVORITE_ITEM = {
    "name": "iWarden Fixture Favorite",
    "username": "favorite-user",
    "password": "favorite item password",
}
# A login carrying two seeded passkeys (fido2Credentials), so the passkey
# display (§A) and management (§D — including remove-one-of-two) test cases
# run without a live WebAuthn registration. The rpId is a fixture domain on
# purpose: these credentials are not registered with any real relying party,
# so they can never collide with passkeys created through webauthn.io.
PASSKEY_ITEM = {
    "name": "iWarden Fixture Passkey",
    "username": "passkey-user",
    "password": "passkey item password",
    "rpId": "seeded.iwarden.test",
    "rpName": "Seeded Fixture RP",
    "userNames": ["seeded-passkey-1", "seeded-passkey-2"],
}
# A login carrying the reserved `tags` custom field (docs/design/TAGS.md
# Option A), so the tags read path can be verified against data this client
# did not write.
TAGGED_ITEM = {
    "name": "iWarden Tagged Login",
    "username": "tagged-user",
    "password": "tagged item password",
    "tags": "fixture, Work, shared-with-spouse",
}
# A secure note exercising the Notes-Markdown safe subset: inline styles
# that must render, plus a link and an image reference that must be INERT
# (nothing tappable, nothing fetched) per the accepted security review.
MARKDOWN_NOTE = {
    "name": "iWarden Markdown Note",
    "notes": "recovery: **GHJK-1234** use `code` _now_\n"
             "[click me](https://attacker.example/?q=exfil)\n"
             "![pixel](https://attacker.example/x.png)\n"
             "plain last line",
}
# A fixture text Send created with the WEB VAULT's key derivation (HKDF
# extract+expand, salt "bitwarden-send", info "send"), so the Swift client
# can prove cross-client Send interop by decrypting a Send it did not
# create — the browser-free replacement for the web-vault open test while
# Vaultwarden's bundled web vault rejects its own send_access grant.
SEND_FIXTURE = {
    "name": "iWarden Fixture Send",
    "text": "cross-client send interop proof \u2709",
}
# A fixture organization with one collection and one shared login, so the
# org-support code can prove: RSA-unwrapping the org key from the profile,
# decrypting the collection name (EncString under the org key), and
# decrypting an org-owned cipher. Seeded on pbkdf2-user (the org owner).
ORG_FIXTURE = {
    "name": "iWarden Fixture Org",
    "collectionName": "iWarden Org Collection",
    "itemName": "iWarden Org Login",
    "itemUsername": "org-user",
    "itemPassword": "org item password",
}
# A small, known set of logins for the import de-duplication test plan
# (docs/TEST_PLAN_MACOS_5.md). Seeded into a dedicated account so re-import
# testing has deterministic dedup keys (name + username + first URI) and
# doesn't pollute the passkey/round3 account. The companion import files in
# that plan are built to match these exactly.
DEDUP_ITEMS = [
    {"name": "Alpha Login", "username": "alpha@example.com",
     "password": "alpha item password", "uri": "https://alpha.example"},
    {"name": "Beta Login", "username": "beta@example.com",
     "password": "beta item password", "uri": "https://beta.example"},
    {"name": "Gamma Login", "username": "gamma@example.com",
     "password": "gamma item password", "uri": "https://gamma.example"},
]
# Authenticator secret for the 2FA fixture accounts (base32).
TWO_FACTOR_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
ACCOUNTS = [
    # Dedicated full-content account for automated official-client interchange.
    # Separate from interactive/2FA and existing exact-count fixture cases.
    {"email": "compatibility-user@iwarden.test", "kdf": 0, "kdfIterations": 600000,
     "kdfMemory": None, "kdfParallelism": None, "seedItems": True, "seedFields": True},
    {"email": "pbkdf2-user@iwarden.test", "kdf": 0, "kdfIterations": 600000,
     "kdfMemory": None, "kdfParallelism": None, "seedItems": True},
    {"email": "argon2-user@iwarden.test", "kdf": 1, "kdfIterations": 3,
     "kdfMemory": 16, "kdfParallelism": 4, "seedItems": True},
    {"email": "totp2fa-user@iwarden.test", "kdf": 0, "kdfIterations": 600000,
     "kdfMemory": None, "kdfParallelism": None, "seedItems": False,
     "twoFactorSecret": TWO_FACTOR_SECRET},
    # Round 3: a single account with everything the VM test plan needs —
    # authenticator 2FA enabled AND a full item set (login, folder, TOTP,
    # card, and the linked/boolean fields item). Point iWarden's self-hosted
    # server at this Vaultwarden and sign in as this account.
    {"email": "round3-user@iwarden.test", "kdf": 0, "kdfIterations": 600000,
     "kdfMemory": None, "kdfParallelism": None, "seedItems": True,
     "seedFields": True, "twoFactorSecret": TWO_FACTOR_SECRET},
    # Round 5: a clean account holding exactly the three DEDUP_ITEMS logins, no
    # 2FA, for the import de-duplication plan (docs/TEST_PLAN_MACOS_5.md). Kept
    # separate so re-import duplicates don't pollute the passkey/round3 vault.
    {"email": "round5-user@iwarden.test", "kdf": 0, "kdfIterations": 600000,
     "kdfMemory": None, "kdfParallelism": None, "seedItems": False,
     "seedDedup": True},
    # SSO: the Vaultwarden account the Keycloak `sso-user` maps to by email
    # (SSO_SIGNUPS_MATCH_EMAIL). It is a normal master-password account —
    # Vaultwarden's default SSO keeps the master password for vault decryption,
    # so pre-creating it here means the SSO login (browser auth via Keycloak)
    # decrypts against a known password rather than triggering a set-password
    # flow. The fixture PASSWORD matches the Keycloak credential (both
    # "fixture master password 2026!"), so the browser and the in-app master
    # password are the same string. Used by docs/TEST_PLAN_MACOS_19.md with the
    # rig in SSO mode (scripts/rig_host.sh sso).
    {"email": "sso-user@iwarden.test", "kdf": 0, "kdfIterations": 600000,
     "kdfMemory": None, "kdfParallelism": None, "seedItems": True},
]


def totp_code(base32_secret: str) -> str:
    """RFC 6238, SHA-1, 6 digits, 30-second period."""
    key = base64.b32decode(base32_secret)
    counter = int(time.time() // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = (int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64url(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int = 32) -> bytes:
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def aes256_cbc(key: bytes, iv: bytes, data: bytes, decrypt: bool = False) -> bytes:
    args = ["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()]
    if decrypt:
        args.insert(2, "-d")
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


def enc_string_2(enc_key: bytes, mac_key: bytes, plaintext: bytes, iv: bytes | None = None) -> str:
    iv = iv or os.urandom(16)
    ct = aes256_cbc(enc_key, iv, plaintext)
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return f"2.{b64(iv)}|{b64(ct)}|{b64(mac)}"


def dec_string_2(serialized: str, enc_key: bytes, mac_key: bytes) -> bytes:
    header, payload = serialized.split(".", 1)
    assert header == "2", f"expected type 2 EncString, got {header}"
    iv, ct, mac = (base64.b64decode(part) for part in payload.split("|"))
    expected = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    assert hmac.compare_digest(mac, expected), "MAC mismatch"
    return aes256_cbc(enc_key, iv, ct, decrypt=True)


def enc_buffer_2(enc_key: bytes, mac_key: bytes, plaintext: bytes) -> bytes:
    """Binary EncArrayBuffer type 2: [2] + iv(16) + mac(32) + ciphertext — the
    on-the-wire form for attachment file contents."""
    iv = os.urandom(16)
    ct = aes256_cbc(enc_key, iv, plaintext)
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return bytes([2]) + iv + mac + ct


def post_multipart(path: str, blob: bytes, token: str) -> int:
    """Direct (fileUploadType 0, Vaultwarden) attachment upload: multipart POST
    of the encrypted blob under the field name `data`."""
    boundary = "----iWardenFixtureBoundary"
    body = (
        f"--{boundary}\r\n".encode()
        + b'Content-Disposition: form-data; name="data"; filename="file"\r\n'
        + b"Content-Type: application/octet-stream\r\n\r\n"
        + blob + b"\r\n"
        + f"--{boundary}--\r\n".encode()
    )
    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Authorization": f"Bearer {token}",
    }
    request = urllib.request.Request(BASE + path, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


# A visible 128x128 solid-red PNG. (Was a 1x1 transparent pixel, which made the
# in-app preview and the privacy-shield test show nothing to look at.)
ATTACH_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAIAAABMXPacAAAAyElEQVR42u3RQREAAAjDsMmZfz2IQQY8"
    "clcFTabVYbEAAAABACAAAAQAgAAAEAAAAgBAAAAIAAABACAAAAQAgAAAEAAAAgBAAAAIAAABACAAAAQA"
    "gAAAEAAAAgBAAAAIAAABACAAAAQAgAAAEAAAAgBAAAAIAAABACAAAAQAgAAAEAAAAgBAAAAAcAEAAAEA"
    "IAAABACAAAAQAAACAEAAAAgAAAEAIAAABACAAAAQAAACAEAAAAgAAAEAIAAABACAAAAQAAACAEAAAAgA"
    "AAEAIAAABACAAAAQAAAC8KEF1SwEZqDnvLAAAAAASUVORK5CYII="
)
ATTACH_TXT = b"Hello from an iWarden fixture attachment.\nPlain text, for the in-app preview test.\n"


def minimal_pdf() -> bytes:
    """A tiny, valid one-page PDF (correct xref offsets) that PDFKit renders."""
    stream = b"BT /F1 20 Tf 24 60 Td (iWarden Fixture PDF) Tj ET\n"
    objs = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 320 120]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
        b"<</Length " + str(len(stream)).encode() + b">>stream\n" + stream + b"endstream",
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
    ]
    pdf = b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(pdf))
        pdf += str(i).encode() + b" 0 obj" + obj + b"\nendobj\n"
    xref = len(pdf)
    pdf += b"xref\n0 " + str(len(objs) + 1).encode() + b"\n0000000000 65535 f \n"
    for off in offsets:
        pdf += ("%010d 00000 n \n" % off).encode()
    pdf += (
        b"trailer<</Root 1 0 R/Size " + str(len(objs) + 1).encode() + b">>\n"
        + b"startxref\n" + str(xref).encode() + b"\n%%EOF\n"
    )
    return pdf


def generate_rsa_keypair() -> tuple[bytes, bytes]:
    """Returns (pkcs8_private_der, spki_public_der) via the openssl CLI."""
    with tempfile.TemporaryDirectory() as tmp:
        pem = os.path.join(tmp, "key.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", pem],
            capture_output=True, check=True,
        )
        private_der = subprocess.run(
            ["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", pem, "-outform", "DER"],
            capture_output=True, check=True,
        ).stdout
        public_der = subprocess.run(
            ["openssl", "rsa", "-in", pem, "-pubout", "-outform", "DER"],
            capture_output=True, check=True,
        ).stdout
    return private_der, public_der


def http(method: str, path: str, body=None, token=None, form=False, auth_email=None, headers=None):
    headers = dict(headers) if headers else {}
    data = None
    if token and isinstance(body, dict) and path.startswith('/api/ciphers'):
        # Current servers require the authenticated user's routing id.
        claims = json.loads(base64.urlsafe_b64decode(token.split('.')[1] + '==='))
        target = body.get('cipher', body)
        if 'type' in target:
            target.setdefault('encryptedFor', claims['sub'])
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if auth_email:
        headers["Auth-Email"] = b64url(auth_email)
    headers["Accept"] = "application/json"
    # Vaultwarden 1.38.0 refuses sign-ins without it. Same value as WardenClient.
    headers.setdefault("Bitwarden-Client-Version", "2025.6.0")
    request = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            return error.code, json.loads(raw)
        except json.JSONDecodeError:
            return error.code, raw.decode(errors="replace")


def master_key_for(account) -> bytes:
    email = account["email"]
    if account["kdf"] == 0:
        return hashlib.pbkdf2_hmac(
            "sha256", PASSWORD.encode(), email.encode(), account["kdfIterations"], 32
        )
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        PASSWORD.encode(),
        hashlib.sha256(email.encode()).digest(),
        time_cost=account["kdfIterations"],
        memory_cost=account["kdfMemory"] * 1024,
        parallelism=account["kdfParallelism"],
        hash_len=32,
        type=Type.ID,
    )


def user_key_for(email: str) -> bytes:
    return hashlib.sha512(b"iwarden fixture user key " + email.encode()).digest()


def server_hash(master_key: bytes) -> str:
    return b64(hashlib.pbkdf2_hmac("sha256", master_key, PASSWORD.encode(), 1, 32))


def login(account, master_key):
    form = {
        "grant_type": "password",
        "username": account["email"],
        "password": server_hash(master_key),
        "scope": "api offline_access",
        "client_id": "web",
        "deviceType": "9",
        "deviceIdentifier": str(uuid.uuid5(uuid.NAMESPACE_DNS, "fixtures." + account["email"])),
        "deviceName": "iwarden-fixtures",
    }
    if secret := account.get("twoFactorSecret"):
        # Harmless before 2FA is enabled; required afterwards.
        form["twoFactorProvider"] = "0"
        form["twoFactorToken"] = totp_code(secret)
        form["twoFactorRemember"] = "0"
    return http("POST", "/identity/connect/token", form, form=True, auth_email=account["email"])


def ensure_two_factor(token: str, master_key: bytes, secret: str):
    status, current = http("GET", "/api/two-factor", token=token)
    assert status == 200, f"two-factor list failed: {status} {current}"
    for provider in current.get("data", []):
        if provider.get("type") == 0 and provider.get("enabled"):
            return "already enabled", secret
    status, setup = http("POST", "/api/two-factor/get-authenticator", {
        "masterPasswordHash": server_hash(master_key),
    }, token=token)
    assert status == 200, f"authenticator setup failed: {status} {setup}"
    payload = {
        "key": secret,
        "token": totp_code(secret),
        "masterPasswordHash": server_hash(master_key),
    }
    if verification := setup.get("userVerificationToken"):
        secret = setup["authenticator"]["key"]
        payload.update(key=secret, token=totp_code(secret), userVerificationToken=verification)
    status, response = http("PUT", "/api/two-factor/authenticator", payload, token=token)
    assert status == 200, f"enabling authenticator 2FA failed: {status} {response}"
    return "enabled", secret


SSH_KEY_ITEM_NAME = "Fixture SSH Key"
# A fixed, unencrypted ed25519 OpenSSH key (from ssh-keygen; the same vector the
# WardenCrypto SshKey tests use, so its public key and fingerprint are known).
SSH_PRIVATE_KEY = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    "QyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9ggAAAJgTDn7LEw5+\n"
    "ywAAAAtzc2gtZWQyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9gg\n"
    "AAAEAlQQpsjEsfOL5U+qHGX7yYd8/MphoIgvnG/fgWnBRaL0sUB7uOoUJrQl73xuSAXVPH\n"
    "/DsL8pSFla9uTFVke/2CAAAAFGl3YXJkZW4tdGVzdC1lZDI1NTE5AQ==\n"
    "-----END OPENSSH PRIVATE KEY-----\n"
)
SSH_PUBLIC_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsUB7uOoUJrQl73xuSAXVPH/DsL8pSFla9uTFVke/2C"
    " iwarden-fixture"
)
SSH_FINGERPRINT = "SHA256:oex8ipM/hp74xWdFFaMI/bqVT4+i4LMkHRtVZBDFvEk"


def ensure_ssh_key_item(token: str, user_key: bytes) -> str:
    """A Bitwarden SSH-key cipher (type 5) so the item-display and ssh-agent
    tests have a real key. The private key is the unencrypted OpenSSH form; the
    vault encrypts it at rest like any field.

    Idempotency needs a version header: Vaultwarden omits type-5 ciphers from
    /api/sync unless the request declares a Bitwarden-Client-Version that
    supports SSH keys (>= 2024.12.0). This script's requests carry no such
    header, so the plain sync the sibling seeders use could never see a
    previously seeded key here, and every run added another (the review vault
    had two). The sync below declares a modern client; duplicates accumulated
    by earlier runs are healed by soft-deleting all but one."""
    status, sync = http(
        "GET", "/api/sync", token=token,
        headers={"Bitwarden-Client-Version": "2025.6.0"},
    )
    assert status == 200, f"sync failed: {status} {sync}"
    existing = []
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId") or cipher.get("deletedDate"):
            continue  # org ciphers use the org key; trashed items don't count
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == SSH_KEY_ITEM_NAME:
            existing.append(cipher["id"])
    if existing:
        # One-time heal: keep the first, soft-delete the rest (recoverable
        # from the trash, like the app's own delete flow).
        for duplicate in existing[1:]:
            status, response = http("PUT", f"/api/ciphers/{duplicate}/delete", token=token)
            assert status in (200, 204), f"ssh-key duplicate soft-delete failed: {status} {response}"
        if len(existing) > 1:
            return f"already seeded (soft-deleted {len(existing) - 1} duplicate(s))"
        return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 5,
        "name": enc(SSH_KEY_ITEM_NAME),
        "notes": None,
        "sshKey": {
            "privateKey": enc(SSH_PRIVATE_KEY),
            "publicKey": enc(SSH_PUBLIC_KEY),
            "keyFingerprint": enc(SSH_FINGERPRINT),
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"ssh-key cipher create failed: {status} {response}"
    return "seeded"


def ensure_card_item(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == CARD_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 3,
        "name": enc(CARD_ITEM["name"]),
        "notes": None,
        "card": {
            "cardholderName": enc(CARD_ITEM["cardholderName"]),
            "brand": enc(CARD_ITEM["brand"]),
            "number": enc(CARD_ITEM["number"]),
            "expMonth": enc(CARD_ITEM["expMonth"]),
            "expYear": enc(CARD_ITEM["expYear"]),
            "code": enc(CARD_ITEM["code"]),
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"card cipher create failed: {status} {response}"
    return "seeded"


def register(account, master_key):
    email = account["email"]
    user_key = user_key_for(email)
    stretched_enc = hkdf_expand_sha256(master_key, b"enc")
    stretched_mac = hkdf_expand_sha256(master_key, b"mac")
    private_der, public_der = generate_rsa_keypair()
    payload = {
        "email": email,
        "name": email.split("@")[0],
        "masterPasswordHash": server_hash(master_key),
        "masterPasswordHint": None,
        "key": enc_string_2(stretched_enc, stretched_mac, user_key),
        "kdf": account["kdf"],
        "kdfIterations": account["kdfIterations"],
        "kdfMemory": account["kdfMemory"],
        "kdfParallelism": account["kdfParallelism"],
        "keys": {
            "publicKey": b64(public_der),
            "encryptedPrivateKey": enc_string_2(user_key[:32], user_key[32:], private_der),
        },
    }
    status, verification = http("POST", "/identity/accounts/register/send-verification-email",
                                {"email": email, "name": payload["name"]})
    if status == 200 and isinstance(verification, str):
        payload["emailVerificationToken"] = verification
        return http("POST", "/identity/accounts/register/finish", payload)
    if status != 404:
        return status, verification
    if status == 404:
        status, response = http("POST", "/identity/accounts/register", payload)
    if status == 404:
        status, response = http("POST", "/api/accounts/register", payload)
    return status, response


def ensure_item(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 1,
        "name": enc(ITEM["name"]),
        "notes": enc(ITEM["notes"]),
        "login": {
            "username": enc(ITEM["username"]),
            "password": enc(ITEM["password"]),
            "totp": None,
            "uris": [{"uri": enc(ITEM["uri"]), "match": None}],
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"cipher create failed: {status} {response}"
    return "seeded"


ATTACHMENT_ITEM_NAME = "Attachment Preview Demo"


def ensure_attachment_item(token: str, user_key: bytes) -> str:
    """A login carrying an image, a PDF, and a text attachment — so the in-app
    attachment-preview test needs no file-picker interaction (Round 20 §B)."""
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    cipher_id = None
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == ATTACHMENT_ITEM_NAME:
            if cipher.get("attachments"):
                return "already seeded"
            cipher_id = cipher["id"]
            break

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    if cipher_id is None:
        payload = {
            "type": 1,
            "name": enc(ATTACHMENT_ITEM_NAME),
            "notes": enc("Has image / PDF / text attachments for the preview test."),
            "login": {"username": enc("attach-user"), "password": enc("attach password"),
                      "totp": None, "uris": None},
            "favorite": False, "reprompt": 0, "folderId": None, "organizationId": None, "fields": None,
        }
        status, response = http("POST", "/api/ciphers", payload, token=token)
        assert status == 200, f"attachment item create failed: {status} {response}"
        cipher_id = response["id"]

    for file_name, content in [
        ("preview-image.png", ATTACH_PNG),
        ("preview-doc.pdf", minimal_pdf()),
        ("preview-note.txt", ATTACH_TXT),
    ]:
        att_key = os.urandom(64)
        enc_blob = enc_buffer_2(att_key[:32], att_key[32:], content)
        wrapped_key = enc_string_2(user_key[:32], user_key[32:], att_key)
        enc_name = enc_string_2(user_key[:32], user_key[32:], file_name.encode())
        status, resp = http(
            "POST", f"/api/ciphers/{cipher_id}/attachment/v2",
            {"key": wrapped_key, "fileName": enc_name, "fileSize": len(enc_blob)}, token=token,
        )
        assert status == 200, f"attachment register failed: {status} {resp}"
        att_id = resp.get("attachmentId") or resp.get("id")
        up = post_multipart(f"/api/ciphers/{cipher_id}/attachment/{att_id}", enc_blob, token)
        assert up in (200, 201), f"attachment upload failed ({file_name}): {up}"
    return "seeded"


def ensure_folder(token: str, user_key: bytes) -> str:
    """Returns the fixture folder's id, creating it if needed."""
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for folder in sync.get("folders", []):
        if dec_string_2(folder["name"], user_key[:32], user_key[32:]).decode() == FOLDER_NAME:
            return folder["id"]
    name = enc_string_2(user_key[:32], user_key[32:], FOLDER_NAME.encode())
    status, folder = http("POST", "/api/folders", {"name": name}, token=token)
    assert status == 200, f"folder create failed: {status} {folder}"
    return folder["id"]


def ensure_totp_item(token: str, user_key: bytes, folder_id: str) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == TOTP_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 1,
        "name": enc(TOTP_ITEM["name"]),
        "notes": None,
        "login": {
            "username": enc(TOTP_ITEM["username"]),
            "password": enc(TOTP_ITEM["password"]),
            "totp": enc(TOTP_ITEM["totp"]),
            "uris": None,
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": folder_id,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"totp cipher create failed: {status} {response}"
    return "seeded"


def ensure_fields_item(token: str, user_key: bytes, folder_id: str) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == FIELDS_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    fields = [
        {
            "name": enc(field_name),
            "value": enc(field_value) if field_value is not None else None,
            "type": field_type,
            "linkedId": linked_id,
        }
        for field_name, field_value, field_type, linked_id in FIELDS_ITEM["fields"]
    ]
    payload = {
        "type": 1,
        "name": enc(FIELDS_ITEM["name"]),
        "notes": None,
        "login": {
            "username": enc(FIELDS_ITEM["username"]),
            "password": enc(FIELDS_ITEM["password"]),
            "totp": None,
            "uris": None,
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": folder_id,
        "organizationId": None,
        "fields": fields,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"fields cipher create failed: {status} {response}"
    return "seeded"


def ensure_note_item(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == NOTE_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 2,
        "name": enc(NOTE_ITEM["name"]),
        "notes": enc(NOTE_ITEM["notes"]),
        "secureNote": {"type": 0},
        "favorite": False,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"note cipher create failed: {status} {response}"
    return "seeded"


def ensure_identity_item(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == IDENTITY_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 4,
        "name": enc(IDENTITY_ITEM["name"]),
        "notes": None,
        "identity": {
            "firstName": enc(IDENTITY_ITEM["firstName"]),
            "lastName": enc(IDENTITY_ITEM["lastName"]),
            "email": enc(IDENTITY_ITEM["email"]),
            "city": enc(IDENTITY_ITEM["city"]),
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"identity cipher create failed: {status} {response}"
    return "seeded"


def ensure_favorite_item(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == FAVORITE_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 1,
        "name": enc(FAVORITE_ITEM["name"]),
        "notes": None,
        "login": {
            "username": enc(FAVORITE_ITEM["username"]),
            "password": enc(FAVORITE_ITEM["password"]),
            "totp": None,
            "uris": None,
        },
        "favorite": True,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"favorite cipher create failed: {status} {response}"
    return "seeded"


def generate_p256_pkcs8_der() -> bytes:
    """A fresh P-256 private key as PKCS#8 DER, via the openssl CLI."""
    return subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC",
         "-pkeyopt", "ec_paramgen_curve:P-256", "-outform", "DER"],
        capture_output=True, check=True,
    ).stdout


def b64url_bytes(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def ensure_passkey_item(token: str, user_key: bytes) -> str:
    """Seeds a login carrying two fido2Credentials (Bitwarden passkey format)."""
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == PASSKEY_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    creation = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    credentials = []
    for user_name in PASSKEY_ITEM["userNames"]:
        credentials.append({
            "credentialId": enc("b64." + b64url_bytes(os.urandom(32))),
            "keyType": enc("public-key"),
            "keyAlgorithm": enc("ECDSA"),
            "keyCurve": enc("P-256"),
            "keyValue": enc(b64url_bytes(generate_p256_pkcs8_der())),
            "rpId": enc(PASSKEY_ITEM["rpId"]),
            "userHandle": enc(b64url_bytes(os.urandom(16))),
            "userName": enc(user_name),
            "userDisplayName": enc(user_name),
            "counter": enc("0"),
            "rpName": enc(PASSKEY_ITEM["rpName"]),
            "discoverable": enc("true"),
            "creationDate": creation,
        })
    payload = {
        "type": 1,
        "name": enc(PASSKEY_ITEM["name"]),
        "notes": None,
        "login": {
            "username": enc(PASSKEY_ITEM["username"]),
            "password": enc(PASSKEY_ITEM["password"]),
            "totp": None,
            "uris": [{"uri": enc(f"https://{PASSKEY_ITEM['rpId']}"), "match": None}],
            "fido2Credentials": credentials,
        },
        "favorite": False,
        "reprompt": 0,
        "folderId": None,
        "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"passkey cipher create failed: {status} {response}"
    return "seeded"


def rsa_oaep_sha1(der_key: bytes, data: bytes, decrypt: bool = False, public: bool = False) -> bytes:
    """RSA-OAEP-SHA1 via the openssl CLI (Bitwarden's org-key wrapping)."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "key.der")
        with open(key_path, "wb") as handle:
            handle.write(der_key)
        args = ["openssl", "pkeyutl", "-decrypt" if decrypt else "-encrypt",
                "-inkey", key_path, "-keyform", "DER",
                "-pkeyopt", "rsa_padding_mode:oaep",
                "-pkeyopt", "rsa_oaep_md:sha1", "-pkeyopt", "rsa_mgf1_md:sha1"]
        if public:
            args.insert(args.index("-inkey"), "-pubin")
        return subprocess.run(args, input=data, capture_output=True, check=True).stdout


def public_key_der(private_der: bytes) -> bytes:
    return subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=private_der, capture_output=True, check=True,
    ).stdout


def ensure_tagged_item(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == TAGGED_ITEM["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 1,
        "name": enc(TAGGED_ITEM["name"]),
        "notes": None,
        "login": {"username": enc(TAGGED_ITEM["username"]),
                  "password": enc(TAGGED_ITEM["password"]), "totp": None, "uris": None},
        "favorite": False, "reprompt": 0, "folderId": None, "organizationId": None,
        "fields": [{"type": 0, "name": enc("tags"), "value": enc(TAGGED_ITEM["tags"]), "linkedId": None}],
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"tagged cipher create failed: {status} {response}"
    return "seeded"


def ensure_markdown_note(token: str, user_key: bytes) -> str:
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue
        name = cipher.get("name")
        if name and dec_string_2(name, user_key[:32], user_key[32:]).decode() == MARKDOWN_NOTE["name"]:
            return "already seeded"

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    payload = {
        "type": 2,
        "name": enc(MARKDOWN_NOTE["name"]),
        "notes": enc(MARKDOWN_NOTE["notes"]),
        "secureNote": {"type": 0},
        "favorite": False, "reprompt": 0, "folderId": None, "organizationId": None,
        "fields": None,
    }
    status, response = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"markdown note create failed: {status} {response}"
    return "seeded"


def send_key_from_material(material: bytes) -> bytes:
    """The web-vault derivation: HKDF-SHA256 extract+expand, salt
    "bitwarden-send", info "send", 64 bytes."""
    prk = hmac.new(b"bitwarden-send", material, hashlib.sha256).digest()
    return hkdf_expand_sha256(prk, b"send", 64)


def ensure_send_fixture(token: str, user_key: bytes) -> str:
    """Seeds one text Send (far-future deletion) for the interop test."""
    status, sends = m_http_get_sends(token)
    assert status == 200, f"send list failed: {status} {sends}"
    for send in sends.get("data", []):
        key = send.get("key")
        if not key:
            continue
        try:
            material = dec_string_2(key, user_key[:32], user_key[32:])
        except AssertionError:
            continue
        sk = send_key_from_material(material)
        try:
            name = dec_string_2(send.get("name", ""), sk[:32], sk[32:]).decode()
        except Exception:
            continue
        if name == SEND_FIXTURE["name"]:
            return "already seeded"

    material = os.urandom(16)
    sk = send_key_from_material(material)

    def enc_send(value: str) -> str:
        return enc_string_2(sk[:32], sk[32:], value.encode())

    deletion = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() + 30 * 86400))
    payload = {
        "type": 0,
        "name": enc_send(SEND_FIXTURE["name"]),
        "notes": None,
        "key": enc_string_2(user_key[:32], user_key[32:], material),
        "maxAccessCount": None,
        "expirationDate": None,
        "deletionDate": deletion,
        "disabled": False,
        "hideEmail": False,
        "password": None,
        "authType": 2,  # no password or email check; Vaultwarden 1.38.0 requires it
        "text": {"text": enc_send(SEND_FIXTURE["text"]), "hidden": False},
        "file": None,
    }
    status, response = http("POST", "/api/sends", payload, token=token)
    assert status == 200, f"send fixture create failed: {status} {response}"
    return "seeded"


def m_http_get_sends(token: str):
    return http("GET", "/api/sends", token=token)


def ensure_org_fixture(token: str, user_key: bytes) -> str:
    """Creates the fixture org + collection and shares one login into it."""
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"

    profile = sync.get("profile", {})
    existing = next(
        (org for org in profile.get("organizations", []) if org.get("name") == ORG_FIXTURE["name"]),
        None,
    )
    if existing and any(c.get("organizationId") == existing["id"] for c in sync.get("ciphers", [])):
        return "already seeded"

    # The user's RSA private key arrives wrapped under the user key; the org
    # key gets RSA-encrypted to the derived public key, exactly like a real
    # client inviting itself.
    private_der = dec_string_2(profile["privateKey"], user_key[:32], user_key[32:])
    public_der = public_key_der(private_der)

    if existing:
        org_id = existing["id"]
        org_key = rsa_oaep_sha1(private_der, base64.b64decode(existing["key"].split(".", 1)[1]), decrypt=True)
    else:
        org_key = os.urandom(64)
        wrapped = "4." + b64(rsa_oaep_sha1(public_der, org_key, public=True))
        collection_name = enc_string_2(org_key[:32], org_key[32:], ORG_FIXTURE["collectionName"].encode())
        status, org = http("POST", "/api/organizations", {
            "name": ORG_FIXTURE["name"],
            "billingEmail": "pbkdf2-user@iwarden.test",
            "key": wrapped,
            "collectionName": collection_name,
            "keys": None,
            "planType": 0,
        }, token=token)
        assert status == 200, f"org create failed: {status} {org}"
        org_id = org["id"]

    status, collections = http("GET", f"/api/organizations/{org_id}/collections", token=token)
    assert status == 200 and collections.get("data"), f"collection list failed: {status} {collections}"
    collection_id = collections["data"][0]["id"]

    def enc_user(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    def enc_org(value: str) -> str:
        return enc_string_2(org_key[:32], org_key[32:], value.encode())

    # Share flow like real clients: create a personal cipher, then PUT
    # /share with the content re-encrypted under the org key.
    payload = {
        "type": 1,
        "name": enc_user(ORG_FIXTURE["itemName"]),
        "notes": None,
        "login": {"username": enc_user(ORG_FIXTURE["itemUsername"]),
                  "password": enc_user(ORG_FIXTURE["itemPassword"]), "totp": None, "uris": None},
        "favorite": False, "reprompt": 0, "folderId": None, "organizationId": None, "fields": None,
    }
    status, cipher = http("POST", "/api/ciphers", payload, token=token)
    assert status == 200, f"org cipher create failed: {status} {cipher}"

    share = {
        "cipher": {
            "type": 1,
            "name": enc_org(ORG_FIXTURE["itemName"]),
            "notes": None,
            "login": {"username": enc_org(ORG_FIXTURE["itemUsername"]),
                      "password": enc_org(ORG_FIXTURE["itemPassword"]), "totp": None, "uris": None},
            "favorite": False, "reprompt": 0, "folderId": None,
            "organizationId": org_id, "fields": None,
        },
        "collectionIds": [collection_id],
    }
    status, shared = http("PUT", f"/api/ciphers/{cipher['id']}/share", share, token=token)
    assert status == 200, f"cipher share failed: {status} {shared}"
    return "seeded"


def ensure_dedup_items(token: str, user_key: bytes) -> str:
    """Seeds the three DEDUP_ITEMS logins, each idempotent by name."""
    status, sync = http("GET", "/api/sync", token=token)
    assert status == 200, f"sync failed: {status} {sync}"
    present = set()
    for cipher in sync.get("ciphers", []):
        if cipher.get("organizationId"):
            continue  # org ciphers are encrypted under the org key
        name = cipher.get("name")
        if name:
            present.add(dec_string_2(name, user_key[:32], user_key[32:]).decode())

    def enc(value: str) -> str:
        return enc_string_2(user_key[:32], user_key[32:], value.encode())

    seeded = 0
    for item in DEDUP_ITEMS:
        if item["name"] in present:
            continue
        payload = {
            "type": 1,
            "name": enc(item["name"]),
            "notes": None,
            "login": {
                "username": enc(item["username"]),
                "password": enc(item["password"]),
                "totp": None,
                "uris": [{"uri": enc(item["uri"]), "match": None}],
            },
            "favorite": False,
            "reprompt": 0,
            "folderId": None,
            "organizationId": None,
            "fields": None,
        }
        status, response = http("POST", "/api/ciphers", payload, token=token)
        assert status == 200, f"dedup cipher create failed: {status} {response}"
        seeded += 1
    return "already seeded" if seeded == 0 else f"seeded {seeded}"


def main() -> int:
    secret_path = os.environ.get("VAULTWARDEN_TOTP_SECRET_FILE")
    secrets = {}
    if secret_path and os.path.exists(secret_path):
        with open(secret_path) as source:
            secrets = json.load(source)
    status, _ = http("GET", "/alive")
    if status != 200:
        print(f"Vaultwarden not reachable at {BASE}", file=sys.stderr)
        return 1

    failures = 0
    for account in ACCOUNTS:
        email = account["email"]
        if email in secrets:
            account["twoFactorSecret"] = secrets[email]
        if account["kdf"] == 1:
            try:
                import argon2  # noqa: F401
            except ImportError:
                print(f"[skip] {email}: argon2-cffi not installed")
                continue
        master_key = master_key_for(account)
        status, response = login(account, master_key)
        if status != 200:
            reg_status, reg_response = register(account, master_key)
            if reg_status not in (200, 201, 204):
                print(f"[fail] {email}: register -> {reg_status} {reg_response}")
                failures += 1
                continue
            status, response = login(account, master_key)
            if status != 200:
                print(f"[fail] {email}: login after register -> {status} {response}")
                failures += 1
                continue
            print(f"[ok] {email}: registered and logged in")
        else:
            print(f"[ok] {email}: account already exists, logged in")
        access_token = response["access_token"]
        if secret := account.get("twoFactorSecret"):
            result, actual_secret = ensure_two_factor(access_token, master_key, secret)
            secrets[email] = actual_secret
            if actual_secret != secret and not secret_path:
                raise RuntimeError("Set VAULTWARDEN_TOTP_SECRET_FILE to retain server-generated fixture secrets")
            if secret_path:
                with open(secret_path, "w") as destination:
                    json.dump(secrets, destination)
                os.chmod(secret_path, 0o600)
            print(f"[ok] {email}: authenticator 2FA {result}")
        if account.get("seedItems"):
            result = ensure_item(access_token, user_key_for(email))
            print(f"[ok] {email}: fixture item {result}")
            if email == "pbkdf2-user@iwarden.test":
                org_result = ensure_org_fixture(access_token, user_key_for(email))
                print(f"[ok] {email}: org fixture (org + collection + shared login) {org_result}")
                send_result = ensure_send_fixture(access_token, user_key_for(email))
                print(f"[ok] {email}: send fixture (web-vault derivation) {send_result}")
            folder_id = ensure_folder(access_token, user_key_for(email))
            totp_result = ensure_totp_item(access_token, user_key_for(email), folder_id)
            print(f"[ok] {email}: TOTP item in '{FOLDER_NAME}' {totp_result}")
            card_result = ensure_card_item(access_token, user_key_for(email))
            print(f"[ok] {email}: card item {card_result}")
            if account.get("seedFields"):
                fields_result = ensure_fields_item(access_token, user_key_for(email), folder_id)
                print(f"[ok] {email}: fields item (text/hidden/boolean/linked) {fields_result}")
                attach_result = ensure_attachment_item(access_token, user_key_for(email))
                print(f"[ok] {email}: attachment preview item (image/PDF/text) {attach_result}")
                note_result = ensure_note_item(access_token, user_key_for(email))
                print(f"[ok] {email}: secure note {note_result}")
                identity_result = ensure_identity_item(access_token, user_key_for(email))
                print(f"[ok] {email}: identity {identity_result}")
                favorite_result = ensure_favorite_item(access_token, user_key_for(email))
                print(f"[ok] {email}: favorite login {favorite_result}")
                passkey_result = ensure_passkey_item(access_token, user_key_for(email))
                print(f"[ok] {email}: passkey login (two credentials) {passkey_result}")
                tagged_result = ensure_tagged_item(access_token, user_key_for(email))
                print(f"[ok] {email}: tagged login {tagged_result}")
                markdown_result = ensure_markdown_note(access_token, user_key_for(email))
                print(f"[ok] {email}: markdown note {markdown_result}")
                ssh_result = ensure_ssh_key_item(access_token, user_key_for(email))
                print(f"[ok] {email}: ssh key item (ed25519) {ssh_result}")
        if account.get("seedDedup"):
            dedup_result = ensure_dedup_items(access_token, user_key_for(email))
            print(f"[ok] {email}: dedup login set {dedup_result}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
