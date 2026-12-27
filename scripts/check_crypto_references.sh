#!/usr/bin/env bash
#
# Differential check of WardenCrypto's Argon2id/Argon2d/Argon2i and BLAKE2b
# against the upstream C reference implementations, over randomized inputs.
# The unit tests pin the RFC vectors; this catches divergence the fixed
# vectors can't (parameter-space edges, and any upstream change in behavior).
#
# Run weekly by .github/workflows/crypto-reference-check.yml; runnable
# locally from the repo root: ./scripts/check_crypto_references.sh
set -euo pipefail

ARGON2_REPO="https://github.com/P-H-C/phc-winner-argon2"
ARGON2_REF="${ARGON2_REF:-20190702}" # latest upstream release tag
BLAKE2_REPO="https://github.com/BLAKE2/BLAKE2"
# BLAKE2 upstream publishes no tags; the algorithm is frozen (RFC 7693), so
# we track the default branch and log the commit for the run record.
ARGON2_CASES="${ARGON2_CASES:-12}"
BLAKE2_CASES="${BLAKE2_CASES:-50}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> Building WardenCrypto vectors CLI"
swift build --package-path "$ROOT/WardenCrypto" --product warden-crypto-vectors -c release >/dev/null
VECTORS="$ROOT/WardenCrypto/.build/release/warden-crypto-vectors"

echo "==> Building upstream Argon2 ($ARGON2_REF)"
git clone --quiet --depth 1 --branch "$ARGON2_REF" "$ARGON2_REPO" "$WORK/argon2"
make -C "$WORK/argon2" argon2 >/dev/null 2>&1 || make -C "$WORK/argon2" >/dev/null
ARGON2="$WORK/argon2/argon2"

echo "==> Building upstream BLAKE2b reference driver"
git clone --quiet --depth 1 "$BLAKE2_REPO" "$WORK/blake2"
echo "    BLAKE2 upstream commit: $(git -C "$WORK/blake2" rev-parse HEAD)"
cc -O2 -I"$WORK/blake2/ref" -o "$WORK/b2driver" \
    "$ROOT/scripts/blake2b_ref_driver.c" "$WORK/blake2/ref/blake2b-ref.c"

to_hex() { printf %s "$1" | xxd -p -c 4096 | tr -d '\n'; }
random_int() { # random_int MIN MAX (inclusive)
    local min=$1 max=$2
    echo $(( min + RANDOM % (max - min + 1) ))
}

echo "==> Argon2 differential ($ARGON2_CASES randomized cases per variant)"
memory_choices=(64 256 1024 8192 16384)
for variant in id d i; do
    echo "    variant: argon2$variant"
    for _ in $(seq 1 "$ARGON2_CASES"); do
        # ASCII password/salt so the same bytes reach the upstream CLI (which
        # takes them as strings) and our CLI (which takes them as hex).
        password="$(openssl rand -hex "$(random_int 4 24)")"
        salt="$(openssl rand -hex "$(random_int 8 16)")"
        t="$(random_int 1 4)"
        m="${memory_choices[$(random_int 0 4)]}"
        p="$(random_int 1 4)"
        if (( m < 8 * p )); then p=1; fi
        outlen="$(random_int 4 64)"

        ref="$(printf %s "$password" | "$ARGON2" "$salt" -"$variant" -t "$t" -k "$m" -p "$p" -l "$outlen" -r)"
        ours="$("$VECTORS" "argon2$variant" "$(to_hex "$password")" "$(to_hex "$salt")" "$t" "$m" "$p" "$outlen")"
        if [[ "$ref" != "$ours" ]]; then
            echo "ARGON2${variant^^} MISMATCH: t=$t m=$m p=$p outlen=$outlen password=$password salt=$salt"
            echo "  upstream: $ref"
            echo "  ours:     $ours"
            exit 1
        fi
    done
done

echo "==> BLAKE2b differential ($BLAKE2_CASES randomized cases)"
for _ in $(seq 1 "$BLAKE2_CASES"); do
    len="$(random_int 0 1024)"
    if (( len > 0 )); then
        input="$(openssl rand -hex "$len" | tr -d '\n')"
    else
        input=""
    fi
    outlen="$(random_int 1 64)"

    ref="$("$WORK/b2driver" "$input" "$outlen")"
    ours="$("$VECTORS" blake2b "$input" "$outlen")"
    if [[ "$ref" != "$ours" ]]; then
        echo "BLAKE2B MISMATCH: len=$len outlen=$outlen"
        echo "  input:    $input"
        echo "  upstream: $ref"
        echo "  ours:     $ours"
        exit 1
    fi
done

echo "All differential checks passed."
