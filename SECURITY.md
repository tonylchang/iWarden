# Security policy

iWarden is a password manager, so security reports are taken seriously and
handled with priority.

## Reporting a vulnerability

**Please report suspected vulnerabilities privately. Do not open a public
issue.**

- Preferred: GitHub's **private vulnerability reporting** (repository →
  **Security** → **Report a vulnerability**).
- Or email **security@1x0.net**.

Please include the affected component and version, reproduction steps, and the
impact. We aim to acknowledge within **72 hours** and to agree a fix and
coordinated-disclosure timeline with you. We're happy to credit reporters.

## Scope

**In scope:** the iWarden apps (iOS / iPadOS / macOS / watchOS), the AutoFill and
Share extensions, the `iwarden` CLI, and the cryptography (`WardenCrypto`) and
sync (`WardenAPI`) engines in this repository.

**Out of scope:** the Bitwarden or Vaultwarden servers themselves (report those
to their respective projects), and physical-access or social-engineering
attacks.

## Design & threat model

Security-relevant design is documented in `docs/THREAT_MODEL.md` and
`docs/design/`: per-feature security reviews (ssh-agent, attachment preview, widgets, emergency
access, key rotation, SSO, the CLI, and more). The cryptography is a first-party
Swift implementation with **no third-party crypto dependency**, tested against
the relevant RFC reference vectors.
