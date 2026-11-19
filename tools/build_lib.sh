#!/bin/sh
# Build the release assets with the pinned toolchain. Each primitive is its own
# independently released asset: one relocation-free unit per build, verified on its own.
#
# Usage: tools/build_lib.sh [ASSET...]     (default: all assets)
#   ASSET is one of: chacha20poly1305 blake2s x25519 ed25519
#
# Every asset has one build, UNIT = ASSET, except ed25519, which has two:
# ed25519_compact and ed25519_fast (link one of them).
# Output in build/lib/ASSET/ (one build) or build/lib/ed25519/BUILD/:
#   m0crypto_UNIT.o        the release unit src/m0crypto_UNIT.S, relocation-free
#   libm0crypto_UNIT.a     deterministic archive of m0crypto_UNIT.o
#   text.bin               the .text bytes (the verified artifact)
#   MANIFEST.txt           toolchain, sha256 of every output and of .text
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
ALL_ASSETS="chacha20poly1305 blake2s x25519 ed25519"
ASSETS=${*:-$ALL_ASSETS}
for a in $ASSETS; do
    case " $ALL_ASSETS " in
        *" $a "*) ;;
        *) echo "usage: tools/build_lib.sh [$ALL_ASSETS]" >&2; exit 2 ;;
    esac
done

EXPECT_CLANG=$(sed -n 's/^clang=//p' "$ROOT/tools/versions.txt")
GOT_CLANG=$(clang --version | sed -n '1s/.*clang version \([0-9.]*\).*/\1/p')
if [ "$GOT_CLANG" != "$EXPECT_CLANG" ]; then
    echo "toolchain mismatch: clang $GOT_CLANG (want $EXPECT_CLANG)" >&2
    exit 1
fi

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
# Builds of an asset, as OUTDIR:UNIT, and the global symbols each build exports.
builds() {
    case $1 in
        ed25519) echo "ed25519/compact:ed25519_compact ed25519/fast:ed25519_fast" ;;
        *) echo "$1:$1" ;;
    esac
}
exports() {
    case $1 in
        chacha20poly1305) echo "m0c_chacha20_xor m0c_chacha20poly1305_decrypt m0c_chacha20poly1305_encrypt" ;;
        blake2s) echo "m0c_blake2s_final m0c_blake2s_init m0c_blake2s_update" ;;
        x25519) echo "m0c_x25519" ;;
        ed25519) echo "m0c_ed25519_pubkey m0c_ed25519_sign m0c_ed25519_verify" ;;
    esac
}
for a in $ASSETS; do
  [ "$a" = ed25519 ] && rm -rf "$ROOT/build/lib/ed25519"
  for b in $(builds "$a"); do
    OUT="$ROOT/build/lib/${b%%:*}"
    U="m0crypto_${b#*:}"
    rm -rf "$OUT"
    mkdir -p "$OUT"
    clang --target=thumbv6m-none-eabi -mcpu=cortex-m0plus -mthumb \
        -Wall -Werror -ffile-prefix-map="$ROOT"=. -I "$ROOT/src" \
        -c "$ROOT/src/$U.S" -o "$OUT/$U.o"
    llvm-ar rcsD "$OUT/lib$U.a" "$OUT/$U.o"
    llvm-objcopy -O binary --only-section=.text "$OUT/$U.o" "$OUT/text.bin"

    # A release unit must be relocation-free, so its .text is the same at any
    # 4-byte-aligned link address.
    if llvm-readelf -S "$OUT/$U.o" | grep -q ' \.rel'; then
        echo "build_lib: $U.o has relocations" >&2; exit 1
    fi
    # It exports exactly the asset's public functions; everything else is internal.
    GOT=$(llvm-nm -g --defined-only "$OUT/$U.o" | awk '{print $3}' | sort | tr '\n' ' ')
    if [ "$GOT" != "$(exports "$a") " ]; then
        echo "build_lib: $U.o exports [$GOT], expected [$(exports "$a")]" >&2; exit 1
    fi
    # Each export is a global Thumb function (odd value) defined in .text.
    TEXT=$(llvm-readelf -S "$OUT/$U.o" | sed -n 's/^ *\[ *\([0-9]*\)\] \.text .*/\1/p')
    for f in $(exports "$a"); do
        llvm-readelf -s "$OUT/$U.o" | awk -v f="$f" -v t="$TEXT" \
            '$8 == f && $4 == "FUNC" && $5 == "GLOBAL" && $7 == t && $2 ~ /[13579bdf]$/ {ok = 1}
             END {exit !ok}' ||
            { echo "build_lib: $U.o: $f is not a global Thumb function in .text" >&2; exit 1; }
    done

    {
        echo "m0-crypto release asset $a"
        echo "source=src/$U.S"
        echo "clang=$GOT_CLANG"
        echo "target=thumbv6m-none-eabi cortex-m0plus"
        echo "text_bytes=$(wc -c < "$OUT/text.bin" | tr -d ' ')"
        echo "text_sha256=$(sha "$OUT/text.bin")"
        echo "object_sha256=$(sha "$OUT/$U.o")"
        echo "archive_sha256=$(sha "$OUT/lib$U.a")"
        echo "symbols:"
        llvm-nm --defined-only -S "$OUT/$U.o" | grep ' T ' | sed 's/^/  /'
    } > "$OUT/MANIFEST.txt"
    cat "$OUT/MANIFEST.txt"
  done
done
