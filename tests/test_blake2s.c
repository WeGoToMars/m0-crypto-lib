/* On-target tests for BLAKE2s-256 (QEMU microbit or a board): known-answer digests from
 * hashlib (tests/blake2s_vectors.h) for the one-shot path at every input and output
 * alignment, for chunked streaming at many chunk sizes (including empty updates), the
 * AAPCS and stack-depth checks the proofs state, and the registers, flags and context each
 * call leaves (init from every entry NZCV, update on each path, final's zeroed context).
 * Test image only. */
#include <stddef.h>
#include <stdint.h>
#include "m0crypto/blake2s.h"
#include "blake2s_internal.h"   /* its _Static_asserts pin the context offsets */
#include "blake2s_vectors.h"

void semihost_write0(const char *s);
int check_call8(void *fn, const uint32_t args[8], uint32_t result[2]);
extern uint32_t cc8_volatile[6];   /* r1, r2, r3, r12, lr, APSR as the call left them */
extern uint32_t cc8_apsr_in;       /* APSR at the call: N, Z, C, V in bits 31-28 */

void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dd = d; const uint8_t *ss = s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memset(void *d, int c, size_t n) {
    uint8_t *dd = d;
    while (n--) *dd++ = (uint8_t)c;
    return d;
}
void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }

static void put_hex(uint32_t v) {
    char b[11] = "0x00000000";
    for (int i = 0; i < 8; i++) b[9 - i] = "0123456789abcdef"[(v >> (4 * i)) & 15];
    semihost_write0(b);
}
static int failures, checks;
static void check(int ok, const char *what, uint32_t a, uint32_t b) {
    checks++;
    if (!ok) {
        failures++;
        semihost_write0("FAIL ");
        semihost_write0(what);
        semihost_write0(" ");
        put_hex(a);
        semihost_write0(" ");
        put_hex(b);
        semihost_write0("\n");
    }
}
static int memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

#define MAXLEN 4096
#define GUARD 8
static uint8_t inbuf[MAXLEN + 8] __attribute__((aligned(4)));
static uint8_t outbuf[32 + 2 * GUARD + 4] __attribute__((aligned(4)));
static m0c_blake2s_ctx ctx;

static void fill_in(size_t off, size_t n) {
    for (size_t i = 0; i < n; i++) inbuf[off + i] = B2V_PATTERN(i);
}
static void clear_out(void) { memset(outbuf, 0xa5, sizeof outbuf); }
static int out_ok(size_t off, const uint8_t *want) {
    for (size_t i = 0; i < GUARD + off; i++) if (outbuf[i] != 0xa5) return 0;
    for (size_t i = GUARD + off + 32; i < sizeof outbuf; i++) if (outbuf[i] != 0xa5) return 0;
    return memeq(outbuf + GUARD + off, want, 32);
}

/* One update, every input offset and output offset 0-3. */
static void test_oneshot(void) {
    for (unsigned v = 0; v < B2V_COUNT; v++) {
        for (size_t io = 0; io < 4; io++) {
            for (size_t oo = 0; oo < 4; oo++) {
                if ((io != oo) && v > 60 && v < 200) continue;   /* keep the run short */
                fill_in(io, b2v_len[v]);
                clear_out();
                m0c_blake2s_init(&ctx);
                m0c_blake2s_update(&ctx, inbuf + io, b2v_len[v]);
                m0c_blake2s_final(&ctx, outbuf + GUARD + oo);
                check(out_ok(oo, b2v_digest[v]), "oneshot", v, (uint32_t)(io * 4 + oo));
            }
        }
    }
}

/* Chunked streaming, with an empty update (NULL) between chunks. */
static void test_chunked(void) {
    static const uint16_t chunks[] = {1, 3, 63, 64, 65, 127, 128, 129, 200};
    for (unsigned v = 0; v < B2V_COUNT; v++) {
        if (v > 20 && v < 190 && (v & 3) != 0) continue;   /* a spread of lengths */
        fill_in(1, b2v_len[v]);
        for (unsigned c = 0; c < sizeof chunks / sizeof chunks[0]; c++) {
            if (b2v_len[v] >= 1024 && chunks[c] < 3) continue;   /* bound the 1-byte runs */
            clear_out();
            m0c_blake2s_init(&ctx);
            size_t done = 0;
            while (done < b2v_len[v]) {
                size_t n = b2v_len[v] - done;
                if (n > chunks[c]) n = chunks[c];
                m0c_blake2s_update(&ctx, inbuf + 1 + done, n);
                m0c_blake2s_update(&ctx, NULL, 0);
                done += n;
            }
            m0c_blake2s_final(&ctx, outbuf + GUARD + 1);
            check(out_ok(1, b2v_digest[v]), "chunked", v, chunks[c]);
        }
    }
}

/* AAPCS (r4-r11, sp) and stack depth, from the caller's view. */
static uint32_t peak_init, peak_upd, peak_fin;
static void test_abi(void) {
    uint32_t args[8] = {0}, res[2];
    fill_in(0, 200);
    args[0] = (uint32_t)&ctx;
    check_call8((void *)m0c_blake2s_init, args, res);
    check(res[0] == 0, "abi init regs", res[0], 0);
    peak_init = res[1];
    args[1] = (uint32_t)inbuf; args[2] = 200;
    check_call8((void *)m0c_blake2s_update, args, res);
    check(res[0] == 0, "abi update regs", res[0], 0);
    peak_upd = res[1];
    clear_out();
    args[1] = (uint32_t)(outbuf + GUARD);
    check_call8((void *)m0c_blake2s_final, args, res);
    check(res[0] == 0, "abi final regs", res[0], 0);
    peak_fin = res[1];
    check(out_ok(0, b2v_digest[200]), "abi digest", 0, 0);
    check(peak_init <= 4, "stack init", peak_init, 4);
    check(peak_upd <= 160, "stack update", peak_upd, 160);
    check(peak_fin <= 160, "stack final", peak_fin, 160);
}

/* The context with 16 guard bytes on each side, and an output buffer with 16 guard bytes
 * on each side of the 32 digest bytes at offset 0-7 from an 8-aligned address. */
#define G 16
static struct {
    uint8_t g0[G];
    m0c_blake2s_ctx c;
    uint8_t g1[G];
} gc __attribute__((aligned(8)));
static uint8_t gout[G + 8 + 32 + G] __attribute__((aligned(8)));
static uint8_t snap[sizeof(m0c_blake2s_ctx)];

static int all_eq(const uint8_t *p, size_t n, uint8_t v) {
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}
static int guards_ok(void) { return all_eq(gc.g0, G, 0x5a) && all_eq(gc.g1, G, 0x5a); }
static uint8_t *ctxb(void) { return (uint8_t *)&gc.c; }

/* One call through check_call8 with APSR = apsr_in at the call; returns r0. */
static uint32_t call(void *fn, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t apsr_in) {
    uint32_t args[8] = {a0, a1, a2, 0, 0, 0, 0, 0}, res[2];
    cc8_apsr_in = apsr_in;
    uint32_t r0 = (uint32_t)check_call8(fn, args, res);
    cc8_apsr_in = 0;
    check(res[0] == 0, "callee-saved", res[0], 0);
    return r0;
}
#define NZCV_OUT (cc8_volatile[5] >> 28)
static void check_exit0110(const char *what, uint32_t r0, uint32_t r12, uint32_t tag) {
    check(r0 == 0 && cc8_volatile[0] == 0 && cc8_volatile[1] == 0 && cc8_volatile[2] == 0, what,
          tag, r0 | cc8_volatile[0] | cc8_volatile[1] | cc8_volatile[2]);
    check(cc8_volatile[3] == r12, what, tag, cc8_volatile[3]);
    check(NZCV_OUT == 0x6, what, tag, NZCV_OUT);
}
/* gc: guards 0x5a, the context painted 0xc3, then init and update(B2V_PATTERN(0..pre)). */
static void fresh(size_t pre) {
    memset(&gc, 0x5a, sizeof gc);
    memset(&gc.c, 0xc3, sizeof gc.c);
    m0c_blake2s_init(&gc.c);
    fill_in(0, pre);
    m0c_blake2s_update(&gc.c, inbuf, pre);
}

/* B1: init from all 16 entry NZCV values: N0 Z1, C and V those of the entry (each compared on
 * its own), r0 = c + 36, r1 and r2 the IV words 6 and 7, r3 = 0, r12 unchanged. */
static void test_init_flags(void) {
    for (uint32_t f = 0; f < 16; f++) {
        memset(&gc, 0x5a, sizeof gc);
        uint32_t r0 = call((void *)m0c_blake2s_init, (uint32_t)&gc.c, 0, 0, f << 28);
        uint32_t o = NZCV_OUT;
        check(r0 == (uint32_t)&gc.c + 36, "init r0", f, r0);
        check(cc8_volatile[0] == 0x1f83d9ab && cc8_volatile[1] == 0x5be0cd19, "init r1 r2", f,
              cc8_volatile[0]);
        check(cc8_volatile[2] == 0, "init r3", f, cc8_volatile[2]);
        check(cc8_volatile[3] == (uint32_t)m0c_blake2s_init, "init r12", f, cc8_volatile[3]);
        check((o & 0xc) == 0x4, "init N0 Z1", f, o);
        check((o & 2) == (f & 2), "init C = entry C", f, o);
        check((o & 1) == (f & 1), "init V = entry V", f, o);
        check(guards_ok(), "init guards", f, 0);
    }
}

/* B3: update(NULL, 0): NZCV 0110, r0-r3 zero, r12 unchanged, the context bytewise unchanged. */
static void test_update_empty(void) {
    static const uint8_t pre[] = {0, 5, 64};
    for (unsigned k = 0; k < sizeof pre; k++) {
        fresh(pre[k]);
        memcpy(snap, &gc.c, sizeof snap);
        uint32_t r0 = call((void *)m0c_blake2s_update, (uint32_t)&gc.c, 0, 0, 0x90000000u);
        check_exit0110("update empty", r0, (uint32_t)m0c_blake2s_update, pre[k]);
        check(memeq(snap, ctxb(), sizeof snap) && guards_ok(), "update empty ctx", pre[k], 0);
    }
}

/* B4: updates that compress nothing, on the byte path (take < 8) and the copy path (take >= 8),
 * at input alignments 0-3: the buffered bytes, the advanced used count, the untouched rest of
 * the buffer, h and count unchanged, r12 unchanged, NZCV 0110, r0-r3 zero. */
static void test_update_nocompress(void) {
    static const uint8_t pre[] = {0, 3, 33, 57}, len[] = {1, 7, 8, 30};
    for (unsigned a = 0; a < sizeof pre; a++)
        for (unsigned b = 0; b < sizeof len; b++)
            for (size_t al = 0; al < 4; al++) {
                if (pre[a] + len[b] > 64) continue;
                fresh(pre[a]);
                memcpy(snap, &gc.c, sizeof snap);
                for (size_t i = 0; i < len[b]; i++) inbuf[100 + al + i] = (uint8_t)(0x40 + i);
                uint32_t tag = (uint32_t)(pre[a] << 16 | len[b] << 8 | al);
                uint32_t r0 = call((void *)m0c_blake2s_update, (uint32_t)&gc.c,
                                   (uint32_t)(inbuf + 100 + al), len[b], 0x90000000u);
                check_exit0110("update no compression", r0, (uint32_t)m0c_blake2s_update, tag);
                check(gc.c.used == (size_t)(pre[a] + len[b]), "update used", tag, gc.c.used);
                check(memeq(gc.c.buf + pre[a], inbuf + 100 + al, len[b]), "update buffered", tag, 0);
                check(memeq(snap, ctxb(), 40) && memeq(snap + 40, ctxb() + 40, pre[a]) &&
                          memeq(snap + 40 + pre[a] + len[b], ctxb() + 40 + pre[a] + len[b],
                                64 - pre[a] - len[b]) &&
                          memeq(snap + 108, ctxb() + 108, 4) && guards_ok(),
                      "update holes", tag, 0);
            }
}

/* B5: updates that compress: the flush path (used = 64, n > 0) and the direct path (used = 0,
 * n > 64, aligned input), n = 65, 128, 129 (and 1 after a full buffer): r12 zero, NZCV 0110,
 * r0-r3 zero, and the digest after final. */
static void test_update_compress(void) {
    static const uint8_t pre[] = {64, 64, 64, 64, 0, 0, 0}, len[] = {1, 65, 128, 129, 65, 128, 129};
    for (unsigned k = 0; k < sizeof pre; k++) {
        fresh(pre[k]);
        fill_in(0, (size_t)pre[k] + len[k]);
        uint32_t tag = (uint32_t)(pre[k] << 8 | len[k]);
        uint32_t r0 = call((void *)m0c_blake2s_update, (uint32_t)&gc.c, (uint32_t)(inbuf + pre[k]),
                           len[k], 0x90000000u);
        check_exit0110("update compress", r0, 0, tag);
        clear_out();
        m0c_blake2s_final(&gc.c, outbuf + GUARD);
        check(out_ok(0, b2v_digest[pre[k] + len[k]]), "update compress digest", tag, 0);
    }
}

/* B6: final on the aligned path (out bit 2 clear and set) and the byte path (out % 4 = 1, 2,
 * 3), with 0, 1, 63, 64 and 65 pending bytes: the digest, all 112 context bytes zero, the
 * guards around the context and out unchanged, r0-r3 and r12 zero, NZCV 0110. */
static void test_final_wipe(void) {
    static const uint8_t pre[] = {0, 1, 63, 64, 65}, off[] = {0, 4, 1, 2, 3};
    for (unsigned a = 0; a < sizeof pre; a++)
        for (unsigned b = 0; b < sizeof off; b++) {
            fresh(pre[a]);
            memset(gout, 0xa5, sizeof gout);
            uint8_t *out = gout + G + off[b];
            uint32_t tag = (uint32_t)(pre[a] << 8 | off[b]);
            uint32_t r0 = call((void *)m0c_blake2s_final, (uint32_t)&gc.c, (uint32_t)out,
                               0, 0x90000000u);
            check_exit0110("final", r0, 0, tag);
            check(memeq(out, b2v_digest[pre[a]], 32), "final digest", tag, 0);
            check(all_eq(ctxb(), sizeof gc.c, 0), "final ctx zero", tag, 0);
            check(guards_ok(), "final ctx guards", tag, 0);
            check(all_eq(gout, G + off[b], 0xa5) && all_eq(out + 32, sizeof gout - G - off[b] - 32,
                                                           0xa5), "final out guards", tag, 0);
        }
}

/* B7: a context painted before init: init and update leave the padding after used (and the
 * buffer beyond the input) painted, nonzero, up to final; final then zeroes all of it. */
static void test_final_painted(void) {
    fresh(5);
    check(all_eq(ctxb() + 108, 4, 0xc3) && all_eq(gc.c.buf + 5, 59, 0xc3), "painted before final",
          0, 0);
    memset(gout, 0xa5, sizeof gout);
    uint32_t r0 = call((void *)m0c_blake2s_final, (uint32_t)&gc.c, (uint32_t)(gout + G), 0,
                       0x90000000u);
    check_exit0110("final painted", r0, 0, 5);
    check(memeq(gout + G, b2v_digest[5], 32), "final painted digest", 0, 0);
    check(all_eq(ctxb(), 32, 0), "final painted h zero", 0, 0);
    check(all_eq(ctxb() + 32, 8, 0), "final painted count zero", 0, 0);
    check(all_eq(ctxb() + 40, 64, 0), "final painted buf zero", 0, 0);
    check(all_eq(ctxb() + 104, 4, 0), "final painted used zero", 0, 0);
    check(all_eq(ctxb() + 108, 4, 0), "final painted padding zero", 0, 0);
    check(guards_ok() && all_eq(gout, G, 0xa5) && all_eq(gout + G + 32, sizeof gout - G - 32, 0xa5),
          "final painted guards", 0, 0);
}

int main(void) {
    test_oneshot();
    test_chunked();
    test_abi();
    test_init_flags();
    test_update_empty();
    test_update_nocompress();
    test_update_compress();
    test_final_wipe();
    test_final_painted();
    semihost_write0("peak stack bytes: init ");
    put_hex(peak_init);
    semihost_write0(" update ");
    put_hex(peak_upd);
    semihost_write0(" final ");
    put_hex(peak_fin);
    semihost_write0("\n");
    semihost_write0(failures ? "RESULT: FAIL " : "RESULT: PASS ");
    put_hex((uint32_t)checks);
    semihost_write0(" checks\n");
    return failures != 0;
}
