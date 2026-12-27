# Performance Study: Native vs. External Dependencies

iWarden implements Bitwarden-compatible cryptography entirely in Swift on
Apple frameworks, with no third-party runtime dependencies. This study tests
a common intuition — *"all-native should be more performant than a client
built on external dependencies"* — and reports what the measurements
actually show.

## Summary

The intuition is **half right, and the wrong half is the speed half.**

- **Speed: the hypothesis is false.** For the crypto engine, the native
  Swift build is 2–7× *slower* than the C/Rust an external dependency would
  use — both for the hand-rolled primitives (Argon2id, BLAKE2b) and, more
  surprisingly, for the hardware-accelerated bulk-decrypt path. In absolute
  terms all of this is imperceptible except one fixed ~150 ms penalty at
  unlock (the KDF).
- **Footprint & dependencies: the hypothesis is strongly true.** The
  all-native build carries **zero** third-party runtime dependencies and an
  **89 KB** crypto engine, versus an external crypto SDK's 46-crate graph and
  ~370 KB of shipped crypto code (and a real full SDK is several times
  larger).

So the defensible, evidence-backed claim is **not** "iWarden is faster." It
is: *iWarden trades a small, mostly-imperceptible performance cost for zero
third-party runtime dependencies and a crypto engine roughly 4× leaner in
shipped code — a smaller attack surface and supply-chain surface.* That fits
the project's security posture, and unlike a speed claim it survives anyone
who reruns the numbers.

## Method

All numbers below were produced on **Apple M3 / macOS 27**, everything built
in **release / `-O3`**, comparing against the *portable* upstream C reference
implementations and OpenSSL 3 — all on the same machine and the same ARMv8
crypto hardware. Reproduce with the two committed scripts:

```sh
./scripts/benchmark_crypto.sh    # speed: Swift vs C/OpenSSL
./scripts/measure_footprint.sh   # footprint: dependencies + code size
```

Fairness rules applied:

- **Release/`-O3` on both sides.** A debug Swift build would be unfairly slow.
- **Median of many in-process iterations**, warm-up discarded; sub-microsecond
  operations are **batched** so they clear the ~1 µs clock resolution.
- **Matched parameters and inputs** (identical KDF cost, identical ciphertext).
- **Layers measured separately** — the KDF (fixed per unlock) and the
  per-item decrypt (scales with vault size) are different costs and are not
  conflated.

## Results — Speed

| Operation | Swift (native) | C / OpenSSL (external) | Swift/C |
| --- | --- | --- | --- |
| Argon2id — cloud KDF (t=3, 64 MiB, p=4) | 172 ms | 25 ms | 6.9× slower |
| Argon2id — PIN wrap (t=3, 16 MiB, p=4) | 40 ms | 5.6 ms | 7.1× slower |
| BLAKE2b — 1 KiB (Argon2 block size) | 2.3 µs | 0.75 µs | 3.0× slower |
| BLAKE2b — 256 KiB (throughput) | 543 µs | 198 µs | 2.7× slower |
| Decrypt — 32 B item (HMAC verify + AES-CBC) | 3.9 µs | 1.9 µs | 2.1× slower |
| Decrypt — 1 KiB item | 5.2 µs | 2.7 µs | 1.9× slower |

*(One representative run; expect run-to-run variance, especially for the
64 MiB Argon2 case whose per-call 64 MiB allocation makes the C median swing
~25–37 ms across runs.)*

**Why the hand-rolled primitives lose (rows 1–4):** Argon2id and BLAKE2b are
the only two primitives Apple provides no framework for, so "native" here
means hand-written Swift competing against optimized C. Swift's bounds
checks and array/`Data` handling can't match a tight C mixing loop. The gap
is likely *understated*: the C baseline is the portable reference, not the
NEON-hand-tuned code a production Rust dependency may ship.

**Why the bulk path loses too (rows 5–6) — the surprise:** hardware AES was
expected to make native win here. It doesn't, because for realistic item
sizes decryption is **overhead-dominated, not throughput-dominated.** Both
sides call the *same* ARMv8 hardware AES, so the raw crypto is a wash; the
decision comes down to per-call overhead, and the Swift path allocates
several `Data` buffers and constructs CryptoKit objects per decrypt where
lean C reuses stack buffers.

**But the magnitudes make this operationally irrelevant.** Decrypting a
**1,000-item vault** is ~3.9 ms native vs ~1.9 ms OpenSSL — a 2 ms difference
across the whole vault, far below perception. The only gap a user can feel
is the KDF: ~172 ms vs ~25 ms, once, at unlock. And that one is a subtle
tradeoff rather than a pure loss — a KDF's *job* is to be slow (brute-force
resistance), so at equal parameters iWarden simply burns more CPU for the
same security. Flipped around: to hit a target unlock time, iWarden must
choose lower KDF parameters than a Rust client, buying less resistance per
second. That is a real, nameable downside.

## Results — Footprint & Dependencies

Dependency audit (provable from the manifests and the linked binary, not
estimated):

- **0** remote SPM packages; every dependency is a local `../Warden*` path
  package. No `Package.resolved`, CocoaPods, Carthage, or `.xcframework`.
- The app bundle embeds **0** frameworks and links **only** system
  frameworks (CryptoKit, Security, Foundation, SwiftUI, …) plus the
  OS-provided Swift runtime.

Crypto engine size, apples-to-apples:

| | iWarden (native) | Equivalent Rust crypto crates |
| --- | --- | --- |
| Shipped crypto machine code | **89 KB** (arm64 `__TEXT`) | **~370 KB** (stripped, LTO, panic=abort) |
| External dependency crates | **0** | **46** transitive |
| Static archive on disk | n/a (compiled into the app) | 5.2 MB |
| Heavy primitives (AES/SHA/HMAC/HKDF/RSA) | delegated to the OS = **0 added bytes** | carried in the crate = most of the code |

For reference, OpenSSL's `libcrypto` (a C external crypto dependency) is a
4.6 MB dylib. The ~370 KB Rust figure is *only the crypto crates* — a real
Bitwarden-style SDK also bundles the vault SDK, a UniFFI bridge, and the Rust
standard library, so its in-app footprint is several times larger.

The 89 KB is iWarden's *entire* crypto engine — Argon2id, BLAKE2b, EncString
parsing, TOTP, the password generator, RSA-OAEP wrapping, key handling. It is
that small precisely because it delegates the heavy primitives to system
frameworks already resident in the OS, whereas an external dependency must
carry its own copies (it cannot assume they are present) and drags 46 crates
into the trusted computing base and supply chain.

For context, the whole app binary (simulator release, **not** App-Store
thinned) is ~10.8 MB for the app plus ~3.7 MB for the AutoFill extension;
crypto is 89 KB of that, and most of the rest is SwiftUI/app code.

## Interpretation

The two results are not in tension — they measure different things and both
are real:

- On **raw speed**, an external C/Rust crypto dependency beats the all-native
  Swift engine everywhere, by 2–7×. The all-native approach is not a
  performance optimization.
- On **footprint and dependency/attack surface**, the all-native approach
  wins decisively: nothing third-party ships, the crypto engine is ~4×
  smaller, and the trusted computing base excludes 46 external crates.

The practical unlock experience is dominated by a single ~150 ms KDF; the
per-item work is imperceptible either way. So the honest position is that
iWarden is *fast enough that its performance is not the reason to choose it*,
and the real reason — consistent with `CONTEXT.md`'s security-first posture —
is the absence of third-party runtime code.

## Threats to validity

- **Portable-C baseline.** The C/Rust references are compiled `-O3` but are
  not hand-SIMD-tuned for arm64; a production dependency with NEON paths
  could be faster still, widening (not narrowing) the speed gap.
- **Micro-benchmarks, not on-device app timing.** These isolate the crypto
  engine. A full on-device "cold-launch-to-vault-visible" measurement (Step 3
  of the study) would be dominated by the one KDF plus UI, and is not yet
  run.
- **Binary sizes are from a simulator release build**, not an App-Store
  thinned/compressed download; the *relative* crypto comparison (89 KB vs
  ~370 KB of arch-specific machine code) is robust, the absolute app size is
  indicative only.
- **The Rust crate set is representative, not Bitwarden's exact SDK**, which
  is not measured here; the real SDK is larger, so the footprint gap is a
  lower bound.
