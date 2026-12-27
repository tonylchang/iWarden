#!/usr/bin/env python3
"""Generates the compatibility vectors embedded in WardenCryptoTests.

Everything here is computed with Python's hashlib/hmac (OpenSSL-backed) and
the openssl CLI for AES-CBC — deliberately independent of the Swift code
under test, so the tests verify Bitwarden-format compatibility rather than
the implementation against itself.

The script is deterministic; re-running it must reproduce the committed
values. It self-checks AES-CBC against NIST SP 800-38A F.2.5 before emitting
anything.
"""

import base64
import hashlib
import hmac
import json
import subprocess


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def pbkdf2(password: bytes, salt: bytes, iterations: int, length: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, iterations, length)


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def aes256_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """PKCS#7-padded AES-256-CBC via the openssl CLI."""
    result = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
        input=plaintext,
        capture_output=True,
        check=True,
    )
    return result.stdout


def enc_string_2(enc_key: bytes, mac_key: bytes, iv: bytes, plaintext: bytes) -> str:
    ct = aes256_cbc_encrypt(enc_key, iv, plaintext)
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return f"2.{b64(iv)}|{b64(ct)}|{b64(mac)}"


# --- Self-check: NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, block 1 ---------
nist_key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
nist_iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
nist_pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
nist_ct = aes256_cbc_encrypt(nist_key, nist_iv, nist_pt)
assert nist_ct[:16].hex() == "f58c4c04d6e5f1ba779eabfb5f7bfbd6", "openssl AES-CBC failed NIST check"

# --- RFC 7914 section 11: PBKDF2-HMAC-SHA-256 test vectors -----------------
rfc7914 = {
    "vector1": pbkdf2(b"passwd", b"salt", 1, 64).hex(),
    "vector2": pbkdf2(b"Password", b"NaCl", 80000, 64).hex(),
}

# --- BLAKE2b vectors (hashlib) ----------------------------------------------
def blake2b(data: bytes, digest_size: int) -> str:
    return hashlib.blake2b(data, digest_size=digest_size).hexdigest()


blake2b_vectors = {
    "abc_64": blake2b(b"abc", 64),  # matches RFC 7693 appendix A
    "empty_64": blake2b(b"", 64),
    "block_128_64": blake2b(bytes(range(128)), 64),        # exactly one block
    "block_129_64": blake2b(bytes(range(129)), 64),        # forces two compressions
    "block_256_64": blake2b((bytes(range(256)) * 2)[:256], 64),
    "iwarden_32": blake2b(b"iWarden", 32),
    "iwarden_28": blake2b(b"iWarden", 28),
    "iwarden_1": blake2b(b"iWarden", 1),
}

# --- Argon2 cross-check vectors (argon2-cffi, optional) ---------------------
argon2_vectors = None
try:
    from argon2.low_level import Type, hash_secret_raw

    argon2_vectors = {
        # A small extra Argon2id pin beyond the RFC 9106 vectors.
        "small": {
            "password": "iWarden argon2 password",
            "salt": "iWarden salt",
            "iterations": 2,
            "memory_kib": 64,
            "parallelism": 2,
            "tag": hash_secret_raw(
                b"iWarden argon2 password", b"iWarden salt",
                time_cost=2, memory_cost=64, parallelism=2, hash_len=32, type=Type.ID,
            ).hex(),
        },
    }
except ImportError:
    pass

# --- Bitwarden-shaped account scenario --------------------------------------
email = "user@example.com"
password = "correct horse battery staple"
iterations = 600000

master_key = pbkdf2(password.encode(), email.encode(), iterations, 32)
server_hash = b64(pbkdf2(master_key, password.encode(), 1, 32))
local_hash = b64(pbkdf2(master_key, password.encode(), 2, 32))
stretched_enc = hkdf_expand_sha256(master_key, b"enc", 32)
stretched_mac = hkdf_expand_sha256(master_key, b"mac", 32)

# Deterministic 64-byte user key and fixture IVs.
user_key = hashlib.sha512(b"iWarden deterministic test user key").digest()
iv_wrap = hashlib.sha256(b"iv-protected-user-key").digest()[:16]
iv_legacy = hashlib.sha256(b"iv-legacy-user-key").digest()[:16]
iv_item = hashlib.sha256(b"iv-vault-item").digest()[:16]

# Current accounts: user key wrapped with the stretched master key (type 2).
protected_user_key = enc_string_2(stretched_enc, stretched_mac, iv_wrap, user_key)

# Legacy accounts: user key wrapped with the unstretched master key (type 0).
legacy_ct = aes256_cbc_encrypt(master_key, iv_legacy, user_key)
legacy_protected_user_key = f"0.{b64(iv_legacy)}|{b64(legacy_ct)}"

# A vault item field encrypted with the user key.
item_plaintext = "The quick brown fox jumps over the lazy dog."
vault_item = enc_string_2(user_key[:32], user_key[32:], iv_item, item_plaintext.encode())

# --- Argon2id account scenario (same email/password/user key) ---------------
argon2_scenario = None
if argon2_vectors is not None:
    from argon2.low_level import Type, hash_secret_raw

    a_master_key = hash_secret_raw(
        password.encode(), hashlib.sha256(email.encode()).digest(),
        time_cost=3, memory_cost=1024, parallelism=4, hash_len=32, type=Type.ID,
    )
    a_stretched_enc = hkdf_expand_sha256(a_master_key, b"enc", 32)
    a_stretched_mac = hkdf_expand_sha256(a_master_key, b"mac", 32)
    iv_a = hashlib.sha256(b"iv-argon2-protected-user-key").digest()[:16]
    argon2_scenario = {
        "iterations": 3,
        "memory_mib": 1,
        "parallelism": 4,
        "master_key": a_master_key.hex(),
        "server_authorization_hash": b64(pbkdf2(a_master_key, password.encode(), 1, 32)),
        "protected_user_key": enc_string_2(a_stretched_enc, a_stretched_mac, iv_a, user_key),
    }

print(json.dumps({
    "nist_f25_ciphertext_pkcs7": nist_ct.hex(),
    "rfc7914": rfc7914,
    "blake2b": blake2b_vectors,
    "argon2": argon2_vectors,
    "argon2_scenario": argon2_scenario,
    "scenario": {
        "email": email,
        "password": password,
        "iterations": iterations,
        "master_key": master_key.hex(),
        "server_authorization_hash": server_hash,
        "local_authorization_hash": local_hash,
        "stretched_enc_key": stretched_enc.hex(),
        "stretched_mac_key": stretched_mac.hex(),
        "user_key": user_key.hex(),
        "protected_user_key": protected_user_key,
        "legacy_protected_user_key": legacy_protected_user_key,
        "vault_item_plaintext": item_plaintext,
        "vault_item": vault_item,
    },
}, indent=2))
