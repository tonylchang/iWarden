# Design: Emergency Access

Status: **Shipped.** This is the original design, kept for its rationale. Author date: 2026-07-17.

Bitwarden Emergency Access lets a user (the **grantor**) designate a trusted
contact (the **grantee**) who, after a grantor-set **wait period**, can gain
**View** (read the grantor's vault) or **Takeover** (reset the grantor's
master password) access — without the server ever seeing plaintext keys.

## Bitwarden model (what we must match for parity)

1. **Invite** — grantor invites a grantee by email, choosing type (View /
   Takeover) and `waitTimeDays`. Server emails the grantee; relationship
   status `Invited`.
2. **Accept** — grantee accepts the invite (token from the email), status
   `Accepted`. No keys exchanged yet.
3. **Confirm** — grantor fetches the grantee's **public key**, verifies it
   out of band via its **fingerprint phrase**, then RSA-OAEP-encrypts the
   grantor's **user key** to that public key and uploads it. Status
   `Confirmed`. This is the only step that shares key material.
4. **Initiate** — later, the grantee requests access; the `waitTimeDays`
   countdown starts. Status `RecoveryInitiated`.
5. **Approve / auto-approve** — the grantor can approve immediately or reject;
   if the wait elapses without rejection, access auto-approves. Status
   `RecoveryApproved`.
6. **Take over** —
   - **View**: grantee downloads the grantor's vault and the wrapped user
     key, unwraps it with the grantee's RSA private key, and decrypts the
     grantor's ciphers read-only.
   - **Takeover**: grantee sets a **new master password** for the grantor —
     re-wraps the grantor's user key under a new master key and posts it
     (`POST /emergency-access/{id}/password`). Reuses the key-rotation wrap
     primitive (see `KEY_ROTATION.md`).

## What iWarden already has

- **Receiving/unwrap crypto** — `WardenVault/OrgKeyring.swift` is the exact
  pattern for the grantee side: `RsaPrivateKey(protectedPrivateKey:userKey:)`
  then `decryptSharedKey(...)`. An `EmergencyAccessKeyring` mirrors it.
- **Session key material** — an unlocked `VaultSession` exposes `userKey`, the
  cached `encryptedPrivateKey`, and an authed `client`+`accessToken`.
  Reconstructing the account `RsaPrivateKey` on demand is already done in
  `AppModel.accountFingerprint()`.
- **Fingerprint verification** — `WardenCrypto.Fingerprint.phrase(userId:
  publicKeySPKI:)` (shipped) is exactly the out-of-band check for step 3.
- **API plumbing** — `WardenClient.authorizedJSONRequest` + `send` /
  `sendExpectingSuccess` make each `/emergency-access/*` endpoint a one-method
  addition; `validatedPathID` guards the id path segments.
- **UI shell** — a `NavigationLink` in `SettingsView`'s Account section
  (gated `if session.canSync`) → `EmergencyAccessView`, with invite/confirm
  as `.sheet`s. The existing Fingerprint Phrase section is the reusable
  verification-UI pattern.

## Verified endpoints (empirical, Vaultwarden 1.36)

Reverse-engineered + validated live (grantor confirm, grantee view, and
takeover all round-trip against the rig):
- Grantee's public key: `GET /users/{granteeId}/public-key` → `{publicKey:
  <base64 SPKI>}` (Vaultwarden has **no** `/emergency-access/*/public-key`).
- Confirm: `POST /emergency-access/{id}/confirm {key}` (the grantor's user key
  RSA-OAEP-SHA1-wrapped to the grantee, a type-4 EncString).
- Grantee: `GET /granted`, `POST /{id}/initiate`; grantor `POST /{id}/approve`
  · `/reject`.
- View: `POST /{id}/view` → `{ciphers, keyEncrypted}`.
- Takeover: `POST /{id}/takeover` → `{keyEncrypted, kdf, kdfIterations,
  kdfMemory, kdfParallelism}`; then `POST /{id}/password` with
  **`newMasterPasswordHash`** + `key` (the grantor's user key re-wrapped under
  the new master key). Note the field name is `newMasterPasswordHash` (a wrong
  name → bare 422).

## Gaps to close (the real work)

1. **RSA encrypt-to-peer-public-key primitive — does not exist.**
   `RsaPrivateKey` is decrypt-only. Add an `RsaPublicKey` type that parses a
   peer's SPKI DER (inverse of the existing `spki(fromPkcs1:)` /
   `pkcs1(fromPkcs8:)` readers) into a `SecKey` and calls
   `SecKeyCreateEncryptedData` (`.rsaEncryptionOAEPSHA1`, matching Bitwarden's
   type-4 shared-key format). `SecKeyCreateEncryptedData` interop is already
   proven in tests. **Ship with reference-vector tests** (encrypt→decrypt
   round trip against `RsaPrivateKey`, and a fixed Bitwarden vector).
2. **Peer public-key fetch — absent.** Add `GET /emergency-access/{id}/
   public-key` (grantor fetching grantee's key) and the trusted/granted list
   endpoints.
3. **The endpoint set** — `GET /emergency-access/trusted` + `/granted`,
   `POST /invite`, `/{id}/reinvite`, `/{id}/accept`, `/{id}/confirm`,
   `/{id}/initiate`, `/{id}/approve`, `/{id}/reject`, `/{id}/takeover`,
   `/{id}/view`, `/{id}/password`, `DELETE /{id}`. Plus `Codable` models.
4. **Client-name gate** — Bitwarden associates emergency access with the
   account; no special entitlement needed, but the flows are account-online
   only (`session.canSync`).

## Proposed phasing

- **P0 — crypto foundation.** `RsaPublicKey.encrypt` + SPKI-DER parse +
  reference-vector tests. (Also unblocks any future org-item *sharing*.)
- **P1 — grantor management (read).** Trusted-contacts list, invite, cancel,
  and **confirm** (fetch grantee public key → fingerprint verify → encrypt
  user key → upload). This is the security-critical path.
- **P2 — grantee side.** Accept an invite; view the list of accounts one is
  trusted with; initiate a request; and **View** access (download + unwrap +
  read-only render of the grantor's vault). Read-only reuses the existing
  decrypt/display pipeline with the unwrapped grantor key as the content key.
- **P3 — takeover.** Set-new-master-password for the grantor (depends on the
  key-rotation wrap primitive). Highest blast radius; gate behind explicit
  confirmation.

## Security & confidentiality review (required before ship)

This feature deliberately shares account key material, so it needs its own
security review (like `WIDGETS_SECURITY.md`/`NOTES_MARKDOWN_SECURITY.md`)
covering at minimum:

- **Confirm-step fingerprint verification is mandatory and prominent** — the
  grantor must verify the grantee's public-key fingerprint out of band before
  the user key is encrypted to it, or a malicious server could substitute its
  own public key and harvest the vault. This is the single most important
  control.
- The wrapped user key is RSA-OAEP to the grantee's public key; the server
  stores only ciphertext. Verify we never send an unwrapped key.
- Takeover resets a master password: ensure the new protected key is computed
  client-side and the old key material is scrubbed.
- View access should render read-only (mirror the org read-only gate) so a
  grantee can't accidentally mutate the grantor's vault through iWarden.
- Quick-unlock / cached-session interactions: grantee's temporary access to a
  grantor vault must not persist to the encrypted cache.

## Effort estimate

Medium-large. P0 is small and self-contained (~a day, mostly tests). P1+P2
are the bulk (endpoints + two key-exchange flows + management UI + a
security review). P3 is small once key-rotation's wrap helper exists. Best
sequenced **after** the RSA-encrypt primitive lands, and it pairs naturally
with `KEY_ROTATION.md` (shared wrap helper) and would reuse the org
read-only display gate.

## Open questions

- Do we support being a **grantee** (accessing someone else's vault) in v1,
  or grantor-only? Grantee View adds a whole read-only "someone else's vault"
  UI surface.
- Takeover in v1 or defer? It's the riskiest and depends on rotation crypto.
- Recommend: **P0 + P1 (grantor invite/confirm) first**, defer grantee-View
  and takeover to a follow-up once the exchange is proven against Vaultwarden.
