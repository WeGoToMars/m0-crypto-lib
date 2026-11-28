#!/bin/sh
# Build the on-target test images and run them under QEMU's Cortex-M0 "microbit"
# machine with semihosting. QEMU checks ARMv6-M behaviour, not timing.
#   test_chacha20: m0c_chacha20_xor   test_aead: ChaCha20-Poly1305 and Poly1305
#   test_blake2s: BLAKE2s-256 (init, update, final)   test_x25519: X25519 (RFC 7748)
#   test_ed25519_BUILD: Ed25519 (RFC 8032), one image per build (compact, fast)
#   test_irq_UNIT: the unit's exported functions with SysTick exceptions during the calls
#   (tests/irq.c); these images run with -icount so that SysTick counts instructions.
#
# Usage: tools/test_qemu.sh [ASSET...]     (default: all assets)
#   ASSET is one of: chacha20poly1305 blake2s x25519 ed25519
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
ALL_ASSETS="chacha20poly1305 blake2s x25519 ed25519"
ASSETS=${*:-$ALL_ASSETS}
for a in $ASSETS; do
    case " $ALL_ASSETS " in
        *" $a "*) ;;
        *) echo "usage: tools/test_qemu.sh [$ALL_ASSETS]" >&2; exit 2 ;;
    esac
done
has() { case " $ASSETS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
QEMU=${QEMU:-qemu-system-arm}
OUT="$ROOT/build/test"
rm -rf "$OUT"
mkdir -p "$OUT"
CFLAGS="--target=thumbv6m-none-eabi -mcpu=cortex-m0plus -mthumb -Os -ffreestanding -fno-builtin -fno-unwind-tables -fno-asynchronous-unwind-tables -nostdlib -Wall -Wextra -Werror"
T="$ROOT/tests"
cc() { clang $CFLAGS -I "$ROOT/include" -I "$ROOT/src" -I "$ROOT/tests" -c "$1" -o "$OUT/$(basename "$1").o"; }
# Each image links only its own release asset (relocation-free unit).
cc "$T/startup.S"
cc "$T/check_call8.S"
if has chacha20poly1305; then
    for src in "$ROOT/src/m0crypto_chacha20poly1305.S" "$T/check_call.S" "$T/ref_chacha20.c" \
               "$T/test_chacha20.c" "$T/test_aead.c"; do
        cc "$src"
    done
fi
if has blake2s; then cc "$ROOT/src/m0crypto_blake2s.S"; cc "$T/test_blake2s.c"; fi
if has x25519; then cc "$ROOT/src/m0crypto_x25519.S"; cc "$T/test_x25519.c"; fi
if has ed25519; then
    cc "$ROOT/src/m0crypto_ed25519_compact.S"
    cc "$ROOT/src/m0crypto_ed25519_fast.S"
    cc "$T/test_ed25519.c"
fi
link() {   # link IMAGE OBJ...
    img=$1; shift
    ld.lld -T "$T/microbit.ld" --build-id=none -o "$OUT/$img.elf" "$@"
    echo "built $OUT/$img.elf"
}
O=$OUT
IMAGES=""
if has chacha20poly1305; then
IMAGES="$IMAGES test_chacha20 test_aead"
link test_chacha20 "$O/startup.S.o" "$O/m0crypto_chacha20poly1305.S.o" "$O/check_call.S.o" \
    "$O/check_call8.S.o" "$O/ref_chacha20.c.o" "$O/test_chacha20.c.o"
# The Poly1305 entry points are local symbols of the release object (not exported). test_aead
# calls them directly, so its link defines each name as m0c_chacha20_xor (offset 0, Thumb bit
# set) plus the function's offset in the same object: the test runs the release bytes unchanged.
nmoff() { llvm-nm "$O/m0crypto_chacha20poly1305.S.o" | awk -v s="$1" '$2 == "t" && $3 == s { print $1 }'; }
P1305=""
for f in m0c_poly1305_init m0c_poly1305_blocks m0c_poly1305_finish; do
    off=$(nmoff "$f")
    [ -n "$off" ] || { echo "test_qemu: local symbol $f not found" >&2; exit 1; }
    P1305="$P1305 --defsym=$f=m0c_chacha20_xor+0x$off"
done
link test_aead $P1305 "$O/startup.S.o" "$O/m0crypto_chacha20poly1305.S.o" \
    "$O/check_call8.S.o" "$O/test_aead.c.o"
fi
if has blake2s; then
IMAGES="$IMAGES test_blake2s"
link test_blake2s "$O/startup.S.o" "$O/m0crypto_blake2s.S.o" \
    "$O/check_call8.S.o" "$O/test_blake2s.c.o"
fi
if has x25519; then
IMAGES="$IMAGES test_x25519"
# m0c_x25519 uses 516 bytes of stack: check_call8 paints and snapshots 1,024 bytes here.
clang $CFLAGS -DCC8_BYTES=1024 -c "$T/check_call8.S" -o "$O/check_call8_1k.S.o"
link test_x25519 "$O/startup.S.o" "$O/m0crypto_x25519.S.o" \
    "$O/check_call8_1k.S.o" "$O/test_x25519.c.o"
fi
if has ed25519; then
# m0c_ed25519_verify uses 1,764 bytes of stack: check_call8 paints and snapshots 2,048 bytes.
clang $CFLAGS -DCC8_BYTES=2048 -c "$T/check_call8.S" -o "$O/check_call8_2k.S.o"
for b in compact fast; do
    IMAGES="$IMAGES test_ed25519_$b"
    link test_ed25519_$b "$O/startup.S.o" "$O/m0crypto_ed25519_$b.S.o" \
        "$O/check_call8_2k.S.o" "$O/test_ed25519.c.o"
done
fi

# Interrupt test images. irq_text_lo and irq_text_hi bound the asset's .text (anchored at its
# exported symbol ANCHOR, whose value has the Thumb bit set), and irq_end_F = F + size of F for
# each exported function F.
irqsyms() {   # irqsyms OBJ ANCHOR
    aoff=$(llvm-nm "$1" | awk -v s="$2" '$3 == s { print $1 }')
    text=$(llvm-objdump -h "$1" | awk '$2 == ".text" { print "0x" $3 }')
    [ -n "$aoff" ] && [ -n "$text" ] || { echo "test_qemu: $2 or .text not found in $1" >&2; exit 1; }
    printf ' --defsym=irq_text_lo=%s-1-0x%s --defsym=irq_text_hi=%s-1-0x%s+%s' \
        "$2" "$aoff" "$2" "$aoff" "$text"
    llvm-nm -S "$1" | while read -r _off size type name; do
        if [ "$type" = T ]; then printf ' --defsym=irq_end_%s=%s+0x%s' "$name" "$name" "$size"; fi
    done
}
clang $CFLAGS -DSYSTICK_VECTOR -c "$T/startup.S" -o "$O/startup_irq.S.o"
cc "$T/irq.S"
cc "$T/irq.c"
for a in $ASSETS; do
    units=$a
    case $a in
        chacha20poly1305) anchor=m0c_chacha20_xor; c8=check_call8.S.o ;;
        blake2s) anchor=m0c_blake2s_init; c8=check_call8.S.o ;;
        x25519) anchor=m0c_x25519; c8=check_call8_1k.S.o ;;
        ed25519) anchor=m0c_ed25519_pubkey; c8=check_call8_2k.S.o
                 units="ed25519_compact ed25519_fast" ;;
    esac
    cc "$T/test_irq_$a.c"
    for u in $units; do
        IMAGES="$IMAGES test_irq_$u"
        syms=$(irqsyms "$O/m0crypto_$u.S.o" $anchor)   # a failure here stops the script (set -e)
        # shellcheck disable=SC2086
        link test_irq_$u $syms "$O/startup_irq.S.o" \
            "$O/m0crypto_$u.S.o" "$O/$c8" "$O/irq.S.o" "$O/irq.c.o" "$O/test_irq_$a.c.o"
    done
done

STATUS_ALL=0
for img in $IMAGES; do
    LOG="$OUT/$img.log"
    STATUS=0
    case $img in test_irq_*) ICOUNT="-icount shift=6" ;; *) ICOUNT="" ;; esac
    # perl watchdog: kill QEMU if the image hangs (QEMU with -icount ignores SIGALRM).
    perl -e '$t = shift; $p = fork // die; exec @ARGV or exit 127 unless $p;
             $SIG{ALRM} = sub { kill 9, $p; exit 124 }; alarm $t; waitpid $p, 0; exit $? >> 8' \
        "${TIMEOUT:-300}" \
        "$QEMU" -machine microbit -nographic -monitor none -serial none \
        -semihosting-config enable=on,target=native $ICOUNT \
        -kernel "$OUT/$img.elf" > "$LOG" 2>&1 || STATUS=$?
    echo "== $img"
    cat "$LOG"
    if [ "$STATUS" != 0 ] || ! grep -q '^RESULT: PASS' "$LOG"; then
        echo "FAIL: $img: qemu exit status $STATUS" >&2
        STATUS_ALL=1
    fi
done
[ "$STATUS_ALL" = 0 ] || exit 1
echo OK
