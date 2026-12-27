# Design notes and security reviews

These documents record how features were designed and reviewed, and why. They
are dated working notes, so some details describe the plan at the time rather
than the current code. Where they differ, the code and the
[threat model](../THREAT_MODEL.md) are authoritative.

Some notes cite `FEATURES.md`, `STACK.md`, and `CONTEXT.md`. Those were internal
planning documents and are not published. In short, they set three rules:

- Use Apple frameworks only, with no third-party runtime dependencies.
- Put confidentiality ahead of delivery speed.
- Add no attack surface without a clear benefit.

Two designs are not built: the standalone CLI backend
(`CLI_STANDALONE_SECURITY.md`) and the SSH agent login helper
(`SSH_AGENT_HELPER.md`).
