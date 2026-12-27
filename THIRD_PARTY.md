# Third-party notices

iWarden's code is first-party: there are no third-party runtime dependencies,
and the cryptography is implemented in Swift against RFC reference vectors.
It does bundle two third-party **data** files, included under their
respective licenses:

## EFF Large Wordlist

- File: `WardenCrypto/Sources/WardenCrypto/Resources/eff_large_wordlist.txt`
- Source: Electronic Frontier Foundation: "EFF's Long Wordlist" (<https://www.eff.org/dice>)
- License: **Creative Commons Attribution 3.0 (CC BY 3.0)**
- Used for passphrase generation.

## Public Suffix List

- File: `WardenVault/Sources/WardenVault/Resources/public_suffix_list.dat`
- Source: Mozilla Foundation: Public Suffix List (<https://publicsuffix.org/>)
- License: **Mozilla Public License 2.0 (MPL-2.0)**
- Used for URI / domain matching in AutoFill.

## Trademarks

"Bitwarden" and "Vaultwarden" are trademarks of their respective owners. iWarden
is an independent, compatible client and is not affiliated with or endorsed by
either: see `TRADEMARK.md`.
