# Official Bitwarden export corpus

Generated November 9, 2026 by the unmodified `@bitwarden/cli` **2026.2.0** npm
package against disposable Vaultwarden **1.36.0** over HTTPS. The account was
created by `scripts/setup_vaultwarden_fixtures.py`:
`compatibility-user@iwarden.test`. Every identity, password, and private key in
these files is test data; none belongs to a real service/account.

Commands, with the CLI configured to that server and unlocked:

```sh
bw export --format json --output official-plaintext.json
bw export --format encrypted_json --output official-account.json
bw export --format encrypted_json --password 'fixture export password' --output official-password.json
```

The known test account key is SHA-512 of the UTF-8 string
`iwarden fixture user key compatibility-user@iwarden.test` (the Python fixture's
deterministic user-key convention). The password-protected export password is
`fixture export password`.

The corpus contains all five item types, two real OpenSSL-generated P-256
passkey private keys, an existing OpenSSH Ed25519 vector, and plain passkey
creation-date metadata. The Swift tests compare all three independently
generated protection modes, check key usability, and preserve credential field
shapes across re-export. No official client code is linked into the app.
