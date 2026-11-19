#!/bin/sh
# Assemble and check the safegcd proofs with the release axiom policy.
set -eu
cd "$(dirname "$0")"
pilot=$(pwd)
lean="$pilot/../../proofs/lean"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

assemble() {
    source=$1
    section=$2
    artifact=$3
    namespace=$4
    shift 4
    "${CLANG:-clang}" --target=thumbv6m-none-eabi -mcpu=cortex-m0plus -mthumb \
        -Wall -Werror "$@" -c "$source.S" -o "$work/$artifact.o"
    "${LLVM_OBJCOPY:-llvm-objcopy}" -O binary -j "$section" "$work/$artifact.o" "$work/$artifact.bin"
    python3 -I gen_artifact.py "$work/$artifact.bin" "$namespace" > "$work/$artifact.lean"
    diff -u "$lean/SafegcdRow/$artifact.lean" "$work/$artifact.lean"
}

assemble row .text.safegcd_row Artifact SafegcdRow
assemble row .text.safegcd_row ExactArtifact SafegcdRow.ExactArtifact -DM0C_EXACT_ROW
assemble matrix .text.safegcd_matrix MatrixArtifact SafegcdRow.MatrixArtifact
assemble fold .text.safegcd_fold FoldArtifact SafegcdRow.FoldArtifact

if rg -n '\b(sorry|admit|axiom|native_decide|implemented_by|extern)\b' \
        "$lean/SafegcdRow" "$lean/SafegcdTermination"; then
    echo "Forbidden construct in pilot Lean source" >&2
    exit 1
fi

build_and_audit() (
    cd "$1"
    lake build
    lake env lean Audit.lean > "$work/audit.txt"
    python3 -I "$pilot/check_audit.py" Audit.lean "$work/audit.txt"
)

build_and_audit .
build_and_audit termination

for variant in x25519 compact fast; do
    python3 -I "$pilot/../../tools/gen_safegcd.py" "$variant" "$work/$variant.S"
    "${CLANG:-clang}" --target=thumbv6m-none-eabi -mcpu=cortex-m0plus -mthumb \
        -Wall -Werror -c "$work/$variant.S" -o "$work/$variant.o"
    "${LLVM_OBJCOPY:-llvm-objcopy}" -O binary -j .text "$work/$variant.o" "$work/$variant.bin"
    "${LLVM_NM:-llvm-nm}" -S --defined-only "$work/$variant.o" > "$work/$variant.nm"
    python3 -I check_candidate.py "$work/$variant.bin" "$work/$variant.nm" > "$work/$variant.lean"
    if ! (cd termination && lake env lean "$work/$variant.lean") > "$work/$variant-audit.txt" 2>&1; then
        cat "$work/$variant-audit.txt" >&2
        exit 1
    fi
    python3 -I check_audit.py "$work/$variant.lean" "$work/$variant-audit.txt"
    echo "Linked safegcd instructions checked for $variant"
done
