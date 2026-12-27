#!/usr/bin/env bash
#
# Times WardenCrypto's from-scratch Swift Argon2id and BLAKE2b against the
# upstream C reference implementations, on this machine, at matched
# parameters. Answers "how does the hand-rolled Swift compare to the
# C/Rust an external dependency would use?" for exactly the two primitives
# Apple provides no native framework for.
#
# Both sides loop in-process (no per-op fork) and report the MEDIAN
# nanoseconds per operation, so the comparison is core-computation only.
#
# Caveats worth stating alongside any published number:
#   - Release/-O3 on both sides; run on a cool, plugged-in machine.
#   - The C references are compiled -O3 but are the *portable* reference
#     implementations; on Apple Silicon (arm64) they are not hand-SIMD
#     tuned, so a production Rust/C dependency with NEON paths could be
#     faster than the C baseline shown here. This measures Swift vs a solid
#     portable-C baseline, not vs the theoretical fastest native code.
#   - Primitives only. The bulk vault-decrypt path (AES-CBC + HMAC) runs on
#     CryptoKit/CommonCrypto and is measured separately (see the app-level
#     benchmarks), where hardware acceleration favors the native build.
set -euo pipefail

ARGON2_REPO="https://github.com/P-H-C/phc-winner-argon2"
ARGON2_REF="${ARGON2_REF:-20190702}"
BLAKE2_REPO="https://github.com/BLAKE2/BLAKE2"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== Machine =="
sw_vers 2>/dev/null | tr '\n' ' '; echo
sysctl -n machdep.cpu.brand_string 2>/dev/null || true
echo

echo "== Building (release / -O3) =="
swift build --package-path "$ROOT/WardenCrypto" --product warden-crypto-vectors -c release >/dev/null
VECTORS="$ROOT/WardenCrypto/.build/release/warden-crypto-vectors"

git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$ARGON2_REF" "$ARGON2_REPO" "$WORK/argon2"
make -C "$WORK/argon2" >/dev/null 2>&1
ARGON2_LIB="$(ls "$WORK"/argon2/libargon2.a 2>/dev/null || true)"
if [ -z "$ARGON2_LIB" ]; then
    echo "libargon2.a not produced; building object files directly" >&2
    ARGON2_LIB="$WORK/argon2/src/argon2.o $WORK/argon2/src/core.o $WORK/argon2/src/blake2/blake2b.o $WORK/argon2/src/thread.o $WORK/argon2/src/encoding.o $WORK/argon2/src/ref.o"
fi
cc -O3 -I"$WORK/argon2/include" "$ROOT/scripts/argon2_bench_driver.c" $ARGON2_LIB -o "$WORK/argon2_bench"

git clone --quiet --depth 1 "$BLAKE2_REPO" "$WORK/blake2"
echo "argon2 $ARGON2_REF | blake2 $(git -C "$WORK/blake2" rev-parse --short HEAD)"
cc -O3 -I"$WORK/blake2/ref" "$ROOT/scripts/blake2b_bench_driver.c" "$WORK/blake2/ref/blake2b-ref.c" -o "$WORK/blake2b_bench"

# OpenSSL baseline for the bulk-decrypt path (same ARMv8 crypto extensions
# CommonCrypto uses). Skipped with a note if OpenSSL isn't installed.
OPENSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || true)"
HAVE_OPENSSL=0
if [ -n "$OPENSSL_PREFIX" ] && [ -f "$OPENSSL_PREFIX/include/openssl/evp.h" ]; then
    cc -O3 -Wno-deprecated-declarations -I"$OPENSSL_PREFIX/include" \
        "$ROOT/scripts/aes_hmac_bench_driver.c" -L"$OPENSSL_PREFIX/lib" -lcrypto \
        -o "$WORK/aes_hmac_bench"
    echo "openssl $(  "$OPENSSL_PREFIX/bin/openssl" version 2>/dev/null | awk '{print $2}')"
    HAVE_OPENSSL=1
else
    echo "openssl@3 not found (brew install openssl@3); skipping bulk-decrypt comparison"
fi
echo

# Deterministic inputs (fixed hex so runs are comparable).
PW="00112233445566778899aabbccddeeff"                 # 16-byte password
SALT="0011223344556677"                               # 8-byte salt (Argon2 minimum)

row() { # row LABEL PARAMS SWIFT_NS C_NS
    awk -v l="$1" -v p="$2" -v s="$3" -v c="$4" '
    function human(ns) { return ns >= 1e6 ? sprintf("%.3f ms", ns/1e6) : sprintf("%.2f us", ns/1e3) }
    BEGIN {
        printf "%-10s %-26s %14s %14s %9s\n", l, p, human(s), human(c), sprintf("%.2fx", s/c)
    }'
}

printf "%-10s %-26s %14s %14s %9s\n" "Primitive" "Params" "Swift (median)" "C (median)" "Swift/C"
printf "%-10s %-26s %14s %14s %9s\n" "---------" "------" "--------------" "----------" "-------"

# Argon2id at Bitwarden's cloud default (t=3, 64 MiB, p=4, 32-byte key).
SW=$("$VECTORS" bench argon2id "$PW" "$SALT" 3 65536 4 32 25 2>>"$WORK/detail")
C=$("$WORK/argon2_bench" "$PW" "$SALT" 3 65536 4 32 25 2>>"$WORK/detail")
row "Argon2id" "t=3 m=64MiB p=4" "$SW" "$C"

# A lighter Argon2id (t=3, 16 MiB, p=4) — the iWarden PIN-wrap parameters.
SW=$("$VECTORS" bench argon2id "$PW" "$SALT" 3 16384 4 32 40 2>>"$WORK/detail")
C=$("$WORK/argon2_bench" "$PW" "$SALT" 3 16384 4 32 40 2>>"$WORK/detail")
row "Argon2id" "t=3 m=16MiB p=4 (PIN)" "$SW" "$C"

# Hex of N zero bytes (content is timing-irrelevant for BLAKE2b; only the
# length matters). Efficient and avoids the ARG_MAX limit on big literals.
hexbytes() { head -c "$1" /dev/zero | xxd -p -c 1000000 | tr -d '\n'; }

# BLAKE2b over a 1 KiB input (Argon2's internal block size). Sub-µs, so
# batched (1000 ops/sample) to clear the clock resolution.
KIB="$(hexbytes 1024)"
SW=$("$VECTORS" bench blake2b "$KIB" 64 500 1000 2>>"$WORK/detail")
C=$("$WORK/blake2b_bench" "$KIB" 64 500 1000 2>>"$WORK/detail")
row "BLAKE2b" "1 KiB input" "$SW" "$C"

# BLAKE2b over 256 KiB (raw throughput; 512 KiB hex stays under ARG_MAX).
BIG="$(hexbytes 262144)"
SW=$("$VECTORS" bench blake2b "$BIG" 64 4000 2>>"$WORK/detail")
C=$("$WORK/blake2b_bench" "$BIG" 64 4000 2>>"$WORK/detail")
row "BLAKE2b" "256 KiB input" "$SW" "$C"

# Bulk-decrypt path: HMAC-SHA256 verify + AES-256-CBC decrypt of a type-2
# EncString — the per-item cost on unlock. Swift (CommonCrypto/CryptoKit)
# vs OpenSSL, both on the same hardware AES. Realistic field sizes.
if [ "$HAVE_OPENSSL" = 1 ]; then
    KEY="$(openssl rand -hex 64)"     # 64-byte key: 32 enc + 32 mac
    ENCKEY="${KEY:0:64}"; MACKEY="${KEY:64:64}"
    b64hex() { openssl base64 -d -A <<< "$1" | xxd -p -c 1000000 | tr -d '\n'; }
    # Sub-µs per op, so batched (1000/sample) to clear clock resolution.
    for spec in "32:password (32 B)" "1024:note (1 KiB)"; do
        SZ="${spec%%:*}"; LABEL="${spec#*:}"
        PT="$(openssl rand -hex "$SZ")"
        ENC="$("$VECTORS" encrypt "$KEY" "$PT")"
        BODY="${ENC#2.}"; IVB="${BODY%%|*}"; R="${BODY#*|}"; CTB="${R%%|*}"; MACB="${R##*|}"
        IV="$(b64hex "$IVB")"; CT="$(b64hex "$CTB")"; MAC="$(b64hex "$MACB")"
        SW=$("$VECTORS" bench decrypt "$KEY" "$ENC" 500 1000 2>>"$WORK/detail")
        C=$("$WORK/aes_hmac_bench" "$ENCKEY" "$MACKEY" "$IV" "$CT" "$MAC" 500 1000 2>>"$WORK/detail")
        row "Decrypt" "$LABEL" "$SW" "$C"
    done
fi

echo
echo "Swift/C > 1.0 means Swift is slower; < 1.0 means Swift is faster."
echo "Decrypt = the bulk vault path (native CryptoKit/CommonCrypto vs OpenSSL)."
echo "Raw per-op detail:"
cat "$WORK/detail"
