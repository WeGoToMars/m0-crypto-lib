/*
 * m0-crypto: Ed25519 (RFC 8032 section 5.1, pure Ed25519: no context, no
 * prehash).
 * SPDX-License-Identifier: MIT
 *
 * Verified in Lean 4 against the release machine code of both builds:
 * - Correct: pubkey and sign match RFC 8032, and verify accepts exactly the
 *   signatures described at its declaration, for every allowed message
 *   length, any alignment and any overlap of the buffers.
 * - Constant time: for pubkey and sign, the instructions executed and the
 *   memory addresses accessed depend only on addresses and the message
 *   length, never on the seed, the secret key or the message. Verify runs in
 *   variable time: its instructions and addresses also depend on the bytes
 *   of sig, m and pk, which must be public.
 * - Memory: reads only the buffers passed to it, its own code and its stack,
 *   and writes only its output (pk or sig) and its stack, within the stack
 *   size listed below. Verify writes only its stack.
 * - Clean-up: before they return, pubkey and sign erase from their registers
 *   and stack every temporary value they computed from the seed, the secret
 *   key or the message. They write no caller buffer except their output, so
 *   wipe the seed and sk yourself when you no longer need them. Verify gives
 *   no erasure guarantee. Values the processor saves on the stack when an
 *   interrupt arrives are not erased.
 * - Interrupts: a call may be interrupted and returns the same result if
 *   handlers restore every register and flag (a normal C handler does) and
 *   do not write the library code or the call's buffers or stack. Reserve
 *   36 bytes of stack beyond the listed size, plus what handlers push, for
 *   each interrupt that can be active at once on the same stack.
 *
 * Exact conditions and proofs: https://github.com/WeGoToMars/m0-crypto-proofs
 */
#ifndef M0CRYPTO_ED25519_H
#define M0CRYPTO_ED25519_H

#include <stddef.h>
#include <stdint.h>

#ifndef M0C_OK
#define M0C_OK 0   /* success; defined by every status-returning header */
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Two libraries export these three functions: libm0crypto_ed25519_compact.a
 * and libm0crypto_ed25519_fast.a, whose pubkey and sign are faster and use
 * more flash. Link one of them.
 *
 * Keys follow libsodium's layout: seed is the 32-byte RFC 8032 private key,
 * pk the 32-byte public key, sk = seed || pk (64 bytes), and sig = R || S
 * (64 bytes).
 */

/*
 * Computes pk, the RFC 8032 section 5.1.5 public key of seed.
 *
 * Buffers: Any alignment. pk and seed may overlap in any way.
 * Stack:   1,060 bytes.
 */
void m0c_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32]);

/*
 * Computes sig, the RFC 8032 section 5.1.6 signature of the n bytes at m
 * under the secret key sk = seed || pk.
 *
 * Buffers: Any alignment. n must be below 2^32 - 64. sig may overlap sk and m
 *          in any way. When n is 0, m is not accessed and may be NULL.
 * Stack:   1,260 bytes.
 * Caution: sk[32..64) must be m0c_ed25519_pubkey(sk[0..32)). Sign uses it as
 *          the public key without checking it. sk and m must not change
 *          during the call.
 */
void m0c_ed25519_sign(uint8_t sig[64], const uint8_t *m, size_t n,
                      const uint8_t sk[64]);

/*
 * Checks sig = R || S over the n bytes at m under the public key pk. It
 * accepts when R and pk decode as in RFC 8032 section 5.1.3, S is below L,
 * and the cofactorless equation [S]B = R + [k]A holds with
 * k = SHA-512(R || pk || m) reduced modulo L as in RFC 8032 section 6.
 * Decoding rejects y >= p, a y with no matching x, and x = 0 with the sign
 * bit set. Every signature it accepts also passes the cofactored check of
 * RFC 8032 section 5.1.7.
 *
 * Returns: M0C_OK (0) if it accepts, -1 otherwise.
 * Buffers: Any alignment. n must be below 2^32 - 64. sig, m and pk may
 *          overlap in any way. When n is 0, m is not accessed and may be
 *          NULL.
 * Stack:   1,764 bytes.
 * Caution: Variable time: pass only public data. R and pk of small order are
 *          accepted when the equation holds.
 */
int m0c_ed25519_verify(const uint8_t sig[64], const uint8_t *m, size_t n,
                       const uint8_t pk[32]);

#ifdef __cplusplus
}
#endif

#endif
