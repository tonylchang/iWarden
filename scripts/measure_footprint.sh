#!/usr/bin/env bash
#
# Measures iWarden's dependency footprint against what an external crypto
# dependency (the Rust crates a Bitwarden-style SDK uses) would add. This is
# the honest "native win" of the performance study: the all-native build
# pays a speed cost (see benchmark_crypto.sh) but carries zero third-party
# runtime dependencies and a far smaller crypto engine.
#
# Reports: the dependency audit (provable from manifests + linked binary),
# WardenCrypto's compiled code size, and the Rust crypto crates' compiled
# footprint. See docs/PERFORMANCE.md for the full study.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== Dependency audit (iWarden) =="
REMOTE=$({ grep -rh '\.package(url:' "$ROOT"/*/Package.swift 2>/dev/null || true; } | wc -l | tr -d ' ')
LOCAL=$({ grep -rh '\.package(path:' "$ROOT"/*/Package.swift 2>/dev/null || true; } | wc -l | tr -d ' ')
XCREMOTE=$(grep -c "XCRemoteSwiftPackageReference" "$ROOT/iWarden.xcodeproj/project.pbxproj" 2>/dev/null || true)
EXTRA=$({ find "$ROOT" -name Package.resolved -o -name Podfile -o -name Cartfile -o -name "*.xcframework" 2>/dev/null | grep -v "/.build/" || true; } | wc -l | tr -d ' ')
echo "  remote SPM packages:            $REMOTE   (external dependencies)"
echo "  local SPM package edges:        $LOCAL   (../Warden* path packages)"
echo "  xcodeproj remote package refs:  $XCREMOTE"
echo "  Package.resolved/Podfile/Cartfile/xcframework: $EXTRA"
echo

echo "== Native crypto engine size (WardenCrypto, arm64 release) =="
swift build --package-path "$ROOT/WardenCrypto" -c release >/dev/null
TOT=0
for o in "$ROOT"/WardenCrypto/.build/*/release/WardenCrypto.build/*.o; do
    [ -f "$o" ] || continue
    case "$o" in *resource_bundle*) continue;; esac
    t=$(size "$o" 2>/dev/null | awk 'NR==2{print $1}')
    [ -n "$t" ] && TOT=$((TOT + t))
done
awk -v t="$TOT" 'BEGIN{printf "  entire crypto engine __TEXT: %.1f KB\n", t/1024}'
echo "  (AES/SHA/HMAC/HKDF/RSA delegate to system frameworks = 0 added bytes;"
echo "   only Argon2id + BLAKE2b + wrappers/parsing are hand-written code)"
echo

echo "== External crypto dependency footprint (Rust crates) =="
if command -v cargo >/dev/null 2>&1; then
    CRATE="$ROOT/scripts/footprint-cryptodep"
    ( cd "$CRATE" && cargo build --release >/dev/null 2>&1 )
    LIB="$CRATE/target/release/libcryptodep.a"
    CRATES=$(cd "$CRATE" && cargo tree --edges normal --prefix none 2>/dev/null \
        | awk 'NF{print $1}' | sort -u | grep -v '^cryptodep$' | wc -l | tr -d ' ')
    # Actual code shipped: link into a probe, subtract an empty-binary baseline.
    printf 'int main(void){return 0;}\n' > "$WORK/empty.c"
    cc -O3 "$WORK/empty.c" -o "$WORK/empty"
    cat > "$WORK/probe.c" <<'EOF'
#include <stddef.h>
extern int dep_aescbc(const unsigned char*,const unsigned char*,unsigned char*,size_t);
extern void dep_hmac(const unsigned char*,const unsigned char*,size_t,unsigned char*);
extern void dep_pbkdf2(const unsigned char*,size_t,const unsigned char*,size_t,unsigned,unsigned char*);
extern void dep_hkdf(const unsigned char*,size_t,unsigned char*);
extern int dep_argon2(const unsigned char*,size_t,const unsigned char*,size_t,unsigned char*);
extern int dep_rsa(const unsigned char*,size_t,const unsigned char*,size_t,unsigned char*);
int main(void){ volatile void* p[]={dep_aescbc,dep_hmac,dep_pbkdf2,dep_hkdf,dep_argon2,dep_rsa}; return (int)(size_t)p[0]; }
EOF
    cc -O3 "$WORK/probe.c" "$LIB" -o "$WORK/probe" 2>/dev/null
    tt() { size "$1" 2>/dev/null | awk 'NR==2{print $1}'; }
    BASE=$(tt "$WORK/empty"); PROBE=$(tt "$WORK/probe")
    echo "  transitive crates pulled in:   $CRATES"
    ls -l "$LIB" | awk '{printf "  static archive on disk:         %.2f MB\n", $5/1048576}'
    awk -v b="$BASE" -v p="$PROBE" 'BEGIN{printf "  crypto code shipped (stripped): %.0f KB\n", (p-b)/1024}'
else
    echo "  cargo not installed; skipping (brew install rust / rustup)"
fi
echo

echo "== Reference: OpenSSL libcrypto (a C external crypto dependency) =="
OPENSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || true)"
if [ -n "$OPENSSL_PREFIX" ] && [ -f "$OPENSSL_PREFIX/lib/libcrypto.3.dylib" ]; then
    ls -lL "$OPENSSL_PREFIX/lib/libcrypto.3.dylib" | awk '{printf "  libcrypto.3.dylib: %.2f MB\n", $5/1048576}'
else
    echo "  openssl@3 not found; skipping"
fi
