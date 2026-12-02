/*
 * m0-crypto: unkeyed BLAKE2s-256 (RFC 7693), incremental API.
 * SPDX-License-Identifier: MIT
 *
 * Verified in Lean 4 against the release machine code:
 * - Correct: init, any number of updates and final write the RFC 7693 digest
 *   of all the bytes passed to update, for any lengths and alignment.
 * - Constant time: the instructions executed and the memory addresses
 *   accessed depend only on addresses and on the lengths passed since init,
 *   never on the message or the hash state.
 * - Memory: reads only *c, its input, its own code and its stack, and writes
 *   only *c, out (final) and its stack, within the stack size listed below.
 * - Clean-up: before it returns, the function erases from its registers and
 *   stack every temporary value it computed from the message or the hash
 *   state. final also zeroes all 112 bytes of *c. Before final, *c holds the
 *   hash state and up to 64 message bytes: to abandon a stream with secret
 *   data, clear *c yourself, because init does not erase the old buffered
 *   bytes. Values the processor saves on the stack when an interrupt arrives
 *   are not erased.
 * - Interrupts: a call may be interrupted and returns the same result if
 *   handlers restore every register and flag (a normal C handler does) and
 *   do not write the library code or the call's buffers or stack. Reserve
 *   36 bytes of stack beyond the listed size, plus what handlers push, for
 *   each interrupt that can be active at once on the same stack.
 *
 * Exact conditions and proofs: https://github.com/WeGoToMars/m0-crypto-proofs
 */
#ifndef M0CRYPTO_BLAKE2S_H
#define M0CRYPTO_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 112-byte streaming state. Declare it as an ordinary variable and the
 * compiler aligns it:
 *     m0c_blake2s_ctx ctx;
 *     m0c_blake2s_init(&ctx);
 * For manually allocated storage, meet the alignment of m0c_blake2s_ctx
 * (8 bytes with the release ARM toolchain).
 */
typedef struct {
    uint32_t h[8];
    uint64_t count; /* compressed bytes so far (excludes buf), RFC 7693 t */
    uint8_t buf[64];
    size_t used;
} m0c_blake2s_ctx;

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(m0c_blake2s_ctx) == 112, "ARM32 context layout changed");
#elif !defined(__cplusplus) && defined(__STDC_VERSION__) && \
      __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(m0c_blake2s_ctx) == 112, "ARM32 context layout changed");
#endif

/*
 * Initializes *c for a fresh unkeyed BLAKE2s-256 stream.
 *
 * Stack:   4 bytes.
 */
void m0c_blake2s_init(m0c_blake2s_ctx *c);

/*
 * Absorbs n bytes from p into *c (initialized by init and any prior updates).
 *
 * Buffers: p may have any alignment and must not overlap *c. When n == 0, p
 *          is not accessed: it may be NULL, but must not point into *c.
 * Stack:   160 bytes.
 * Caution: Total bytes absorbed across a stream must stay below 2^64 (no
 *          overflow check).
 */
void m0c_blake2s_update(m0c_blake2s_ctx *c, const uint8_t *p, size_t n);

/*
 * Writes the 32-byte BLAKE2s-256 digest of the absorbed bytes to out, then
 * zeroes all 112 bytes of *c.
 *
 * Buffers: out may have any alignment and must not overlap *c.
 * Stack:   160 bytes.
 * Caution: Do not pass *c to update or final again without re-running init.
 */
void m0c_blake2s_final(m0c_blake2s_ctx *c, uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif
