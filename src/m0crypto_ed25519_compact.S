/*
 * m0-crypto library: Ed25519 (RFC 8032 section 5.1), the compact build: one relocation-free
 * release unit.
 * SPDX-License-Identifier: MIT
 *
 * The asset ed25519 has two builds, compact (2 combs) and fast (16 combs), which differ only in
 * the fixed-base comb table and eight immediates; link one of them. Exported: m0c_ed25519_pubkey,
 * m0c_ed25519_sign and m0c_ed25519_verify. SHA-512 and every other routine is internal.
 *
 * Every call and table address inside the unit is resolved by the assembler, so the object has no
 * relocations: its .text bytes are the same at any 4-byte-aligned link address
 * (tools/build_lib.sh checks this). The unit is released and verified on its own.
 */
#define M0C_UNIT 1
#include "ed25519_compact.S"
