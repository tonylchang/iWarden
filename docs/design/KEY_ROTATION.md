# Design: Account / Vault Key Rotation

Status: **shipped.** The July scoping notes at the end are historical.

The app verifies the master password using cached unlock parameters and requires
supported matching authentication/unlock derivation settings. It generates a
new user key, rewraps the RSA private key, builds from raw sync JSON and calls
the rotation endpoint. Successful cleanup removes only the affected account's
cache and quick-unlock material; other cached accounts are retained. Session and
persisted account ownership are rechecked after each await. Lock/switch before
the mutation prevents sending; a late response cannot remove the next account.

Confirmation requests now bind the original account and unlock epoch and are
revoked on dismissal. Persistent-store actions acquire exclusive security and
delivery leases, recheck actual queued/uncertain/unreadable personal intents
after waiting, and refuse rotation when those edits need review. Shared staging
and normal delivery cooperate with that lease for the full live action.

A November 21 scratch-server control also reproduced HTTP 422 because raw sync
objects lacked the write-side `encryptedFor` owner field. The builder now binds
each personal cipher to the validated snapshot profile, refuses conflicting
ownership and preserves unknown fields/organization exclusion. This matches
the pinned server's [CipherData definition](https://github.com/dani-garcia/vaultwarden/blob/6ed6921cc2b0e03b4d74189574d2a5e71c512e97/src/api/core/ciphers.rs#L239-L254).
After the fix, the generated real backend committed rotation despite a dropped
reply; fresh authentication recovered the candidate key and unchanged RSA pair
and item/folder IDs. This does not establish complete encrypted-field fidelity.

November 27. The builder validates recognized key envelopes before submission.
It rewraps existing cipher and Send keys and preserves their independently
encrypted contents. For attachments directly scoped to the account key, it
validates and rewraps the file key and name in the write-side `attachments2`
map. It stops on account-key attachments without an independent file key.
The server applies multiple saves in sequence, so recovery must account for
mixed snapshots. See the [Vaultwarden attachment updates](https://github.com/dani-garcia/vaultwarden/blob/1.37.5/src/api/core/ciphers.rs#L474-L495)
and [Bitwarden request mapping](https://github.com/bitwarden/clients/blob/main/libs/common/src/vault/models/request/cipher.request.ts#L347-L360).

Live HTTPS round trips on generated Vaultwarden 1.37.5 and 1.36.0 verified the
candidate key, the existing login and folder, original attachment names and
bytes for both key scopes, and the original text and file Send links. Recovery
checks the original personal inventory and authenticates known fields in the
same snapshot used for cache replacement. Mixed or missing data retains the
encrypted journal. Recovery was also checked against real partial server writes. Unknown future
fields cannot be verified in advance.

A network failure does not prove that the server made no change, because these
checks cannot cancel a request that already arrived. iWarden therefore saves an
encrypted recovery record before it sends a rotation, and blocks cached unlock
and personal changes until the outcome is known. Imports, passkey registration,
and item, folder, Send, and Emergency Access changes wait for a rotation to
finish. [ROTATION_RECOVERY.md](ROTATION_RECOVERY.md) covers recovery, including
why a sign-in with the old key does not settle the outcome.

## Historical July design

Goal: generate a fresh user key and re-encrypt everything under it, then commit
atomically to the server — the standard response to a suspected key
compromise. Bitwarden exposes a single rotation endpoint that carries the new
protected key, the re-wrapped RSA private key, and every re-encrypted item in
one payload.

## What must be re-encrypted (the full surface)

Rotation re-keys **only personal (org id nil) data** — org-owned ciphers stay
under their org keys, and the org-key wrappings ride on the *unchanged* RSA
keypair, so they need no change.

| Artifact | Where | Re-key action |
|---|---|---|
| Protected user key (`key`) | `StoredAccount.protectedUserKey`, wire `Models.key` | Re-wrap new user key under `masterKey.stretched()` |
| RSA private key (`privateKey`) | `StoredAccount.encryptedPrivateKey`, `RsaPrivateKey(protectedPrivateKey:userKey:)` | Decrypt DER under old key, re-encrypt under new (same keypair) |
| Cipher fields | `Cipher` (name, notes, login user/pass/totp/uris, `fido2Credentials.keyValue`, card, identity, `passwordHistory`, custom `fields`) | Decrypt-under-old → encrypt-under-new, per field |
| Attachment data keys | `Attachment.key` | Re-wrap the per-attachment key (blob unchanged) |
| Send keys | `Send.key` (url-key material) | Re-wrap; Send name/notes/file stay under the derived Send key |
| Folder names | `Folder.name` | Re-encrypt |

Legacy attachments with **no** `key` (content encrypted directly under the old
user key) can't be re-wrapped without re-encrypting the blob — an explicit
edge case to detect and either migrate or refuse.

## Verified payload (empirical, Vaultwarden 1.36, 2026-07-18)

`POST /api/accounts/key-management/rotate-user-account-keys` — the only
rotation endpoint Vaultwarden exposes (the older `/accounts/key` is 404). The
exact struct (from Vaultwarden source + validated against the rig with a
full rotate → re-login → decrypt round trip on throwaway accounts):

```jsonc
{
  "oldMasterKeyAuthenticationHash": "<server auth hash of the current master key>",
  "accountUnlockData": {
    "masterPasswordUnlockData": {
      "kdfType": 0, "kdfIterations": 600000, "kdfMemory": null, "kdfParallelism": null,
      "email": "user@example.com",
      "masterKeyAuthenticationHash": "<server auth hash of the (new) master key>",
      "masterKeyEncryptedUserKey": "<NEW user key, wrapped by stretched(masterKey)>"
    },
    "emergencyAccessUnlockData": [ { "id": "<guid>", "keyEncrypted": "<grantor key re-wrapped to grantee>" } ],
    "organizationAccountRecoveryUnlockData": [ { "organizationId": "<guid>", "resetPasswordKey": "<...>" } ]
  },
  "accountKeys": {
    "accountPublicKey": "<base64 SPKI>",
    "userKeyEncryptedAccountPrivateKey": "<RSA private key, wrapped by NEW user key>"
  },
  "accountData": {
    "ciphers": [ { "id": "<guid>", ...full cipher re-encrypted under the new key } ],
    "folders": [ { "id": "<guid>", "name": "<re-encrypted>" } ],
    "sends": [ /* SendData, re-wrapped */ ]
  }
}
```

**Gotchas confirmed live:**
- The hash fields are **`…AuthenticationHash`**, not `…AuthorizationHash`
  (a wrong name → 422 with a bare Rocket HTML page, no field hint).
- No `passkeyUnlockData` key (unlike Bitwarden cloud's model).
- A password-preserving rotation sends the **same** master-key auth hash for
  both `oldMasterKeyAuthenticationHash` and `masterKeyAuthenticationHash` (the
  master key is unchanged; only the user key rotates).
- `ciphers[]` is the standard cipher shape **plus `id`**; `folders[]` is
  `{id, name}`. Org-owned ciphers are excluded (they stay under the org key).
- On success (200, empty body) the server **deauthorizes other sessions** —
  the pre-rotation access token immediately 401s.

## What iWarden already has

- **All crypto primitives.** `SymmetricCryptoKey.generate()` (new key),
  `.encrypt`/`.decrypt` (type-2 AES-CBC+HMAC), `MasterKey.stretched()` and
  `decryptUserKey(...)`. `EncString.serialized` is the wire form.
- **A re-encrypt builder.** `WardenPortability/CipherEncoder.encode(_:)` —
  "the write-side twin of `VaultService.makeWriteRequest`" — already turns a
  decrypted item into a `CipherWriteRequest` under a given key; reusable to
  produce rotated ciphertext.
- **The whole read side.** Login/unlock flows unwrap the protected user key
  and RSA private key; `VaultKeyStore` holds the quick-unlock copies.

## Gaps to close

1. **Wrap helper on `MasterKey`.** There's `decryptUserKey` but no inverse.
   Add `encryptUserKey(_:) → EncString` = `stretched().encrypt(newUserKey
   .keyMaterial)` (use `withKeyMaterial` so the plaintext scrubs).
2. **The rotation endpoint — absent.** No rotation or master-password-change
   method exists. Add `POST /accounts/key-management/rotate-user-account-keys`
   (Bitwarden's current path; older `POST /accounts/key`) via
   `authorizedJSONRequest` + `sendExpectingSuccess`.
3. **A bespoke bulk rotation payload.** Bitwarden's rotate body wraps each
   item as a *minimal* `{id, <re-encrypted fields>}` object, not a full
   create/update body — the per-item `CipherWriteRequest`/`SendCreateRequest`
   shapes don't map cleanly. Define a rotation-specific `Codable` envelope:
   new `key`, new `privateKey`, `masterPasswordHash` (new), and
   `ciphers`/`folders`/`sends` arrays of minimal re-keyed objects.
   `CipherEncoder` can still produce the field ciphertext inside it.
4. **Local key custody update.** After a successful rotate, overwrite
   `StoredAccount.protectedUserKey` + `encryptedPrivateKey`, swap the session
   `userKey`, and refresh the token (rotation deauthorizes other sessions).
5. **Quick-unlock re-enrollment.** `VaultKeyStore` PIN/biometric copies hold
   the *old* key and will decrypt nothing after rotation. Re-wrapping the PIN
   copy needs the user's PIN (not held at rotation time), so the correct v1
   behavior is `VaultKeyStore.removeAll()` and **prompt to re-enroll**
   PIN/biometric with the new key.

## Proposed sequence

1. Re-prompt for the master password (confirm identity; also lets rotation
   optionally pair with a password change).
2. `newUserKey = SymmetricCryptoKey.generate()`.
3. `newProtectedKey = masterKey.encryptUserKey(newUserKey)` (helper #1).
4. Re-wrap RSA private key under `newUserKey`.
5. For every personal cipher/folder/send/attachment: decrypt-under-old →
   encrypt/​re-wrap-under-new. Do this **off the main actor** (potentially
   thousands of fields) with progress UI.
6. Build the atomic payload and `POST` it (endpoint #2/#3). Treat as
   all-or-nothing — the server applies it transactionally; on failure, nothing
   local changed yet.
7. On success: update cached protected key + private key, swap session key,
   `VaultKeyStore.removeAll()`, refresh token, and force a fresh `resync()`.

## Security & confidentiality

- **Atomicity is the core risk.** A partial rotation (some items under the new
  key, some under the old) corrupts the vault. Do all crypto locally first,
  post one payload, and only mutate local state after the server confirms.
  Never write a half-rotated cache.
- Scrub every transient: the old and new raw key material, decrypted DER, and
  per-item plaintext (`withKeyMaterial`, `zeroize()`).
- Rotation must re-prompt for the master password and should be behind a
  clear, destructive-style confirmation (it signs out other devices and
  drops quick-unlock).
- Verify byte-for-byte round-trip on the rig (rotate, then re-unlock and
  confirm every fixture — logins, TOTP, custom fields, attachments, sends,
  folders — still decrypts) before trusting it. This is a
  reference-vector-grade feature.
- Interaction with **push sync**: a rotation emits change events; the local
  session must apply its own new key, not react to its own `LogOut`.

## Effort estimate

Large, and the **highest-risk** of the three (a bug corrupts the vault). The
crypto primitives exist, but the full re-encryption surface (every field of
every item + attachments + sends + folders + private key), the bespoke atomic
payload, the new endpoint, off-main batch processing with progress, and the
quick-unlock re-enrollment add up. Strongly recommend building it **last** of
the three, with exhaustive rig round-trip tests and a dedicated security
review, and only after emergency-access **takeover** (which shares the
re-wrap-under-new-master-key primitive) or in tandem with it.

## Open questions

- Rotate-only, or offer it as part of a **change-master-password** flow
  (Bitwarden couples them)? Password change alone re-wraps just the protected
  key + private key (cheap); full key rotation re-encrypts everything.
- How to handle legacy keyless attachments (migrate vs refuse).
- Progress/interruption UX for very large vaults (thousands of items).
