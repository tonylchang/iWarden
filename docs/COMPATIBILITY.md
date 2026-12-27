# Compatibility and known limits

This page lists what iWarden has been tested with, and what it does not
support. It was last reviewed for version 1.3.5 (December 2026).

## Tested

| Combination | What was checked |
| --- | --- |
| Vaultwarden 1.36.0 and 1.37.5 over HTTPS | Sign-in, sync, item and folder changes, attachments, Send, and key rotation, against generated accounts |
| Vaultwarden 1.38.0 | Sends and key rotation, including recovery after a refused rotation |
| Official Bitwarden CLI | Import, export, and editing of shared items, including passkeys and SSH keys |
| Official Bitwarden browser extension | Passkeys created in either client sign in from the other |
| Safari on the Mac | Password and passkey AutoFill |
| Apple credential transfer on the Mac | Import and export with a separate test app |

## Not tested or not supported

- **Bitwarden's US and EU cloud servers** are selectable, but have not been
  tested against live accounts.
- **Accounts that use Bitwarden's V2 encryption** cannot sign in. iWarden shows
  an error and leaves the account unchanged. Newer servers may create new
  accounts this way.
- **Sign-in without a master password** (trusted devices, Key Connector, and
  passwordless sign-in) is not supported. SSO works for accounts that unlock
  with a master password.
- **Key rotation** is refused for accounts with separate sign-in and unlock
  derivation settings.
- **Credential transfer with other password managers** depends on each app's own
  support. Only the test app above has been checked.

## Import and export

JSON exports keep passkeys and SSH keys. They leave out attachments,
organization ownership, and archive status. CSV formats carry less, and iWarden
lists what will be left out before it exports.

## Run the checks

With Docker, OpenSSL, Python, Node, and Xcode installed:

```sh
scripts/with_vaultwarden_fixture.sh scripts/check_bitwarden_compatibility.sh
```

The script starts a disposable server with generated accounts, and removes it
when it finishes.
