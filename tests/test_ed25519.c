/* On-target tests for Ed25519 (QEMU microbit or a board), linked once with each build
 * (compact, fast). Test image only.
 * - Every vector of tests/ed25519_vectors.h: m0c_ed25519_pubkey on each seed whose pk is derived,
 *   m0c_ed25519_sign on each (seed || pk, m), m0c_ed25519_verify on each (sig, m, pk) with the
 *   expected 0 or -1. A zero-length message is passed as NULL.
 * - Every alignment of the pointers, guard bytes around each output, and inputs unchanged.
 * - The overlaps include/m0crypto/ed25519.h allows: pk over seed, sig over sk and the message,
 *   and sig, m and pk of verify sharing bytes.
 * - The AAPCS, register-clearing, stack-depth and stack-clearing statements of the header, and
 *   for pubkey and sign the return of the proofs' Call.Wiped at the assembly boundary: raw r0, r1-r3,
 *   r12 and LR zero, N0 Z1 C1 V0, the saved entry LR above the cleared window and the return to it. */
#include <stddef.h>
#include <stdint.h>
#include "m0crypto/ed25519.h"
#include "ed25519_vectors.h"

void semihost_write0(const char *s);
int check_call8(void *fn, const uint32_t args[8], uint32_t result[2]);
extern uint32_t cc8_volatile[6];   /* r1, r2, r3, r12, lr, APSR as fn returned them */
/* Built with CC8_BYTES = 2048: word i is at SP - 2048 + 4 i. */
#define SNAP_WORDS 512
extern uint32_t stack_snapshot[SNAP_WORDS];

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

#define GUARD 8
#define FILL 0xa5
#define MSG_MAX 1024
/* Disjoint buffers: each holds its data at offset GUARD + 0..3, with guard bytes around. */
static uint8_t ibuf[64 + 2 * GUARD + 4] __attribute__((aligned(4)));   /* seed, sk, or sig */
static uint8_t kbuf[32 + 2 * GUARD + 4] __attribute__((aligned(4)));   /* pk of verify */
static uint8_t mbuf[MSG_MAX + 2 * GUARD + 4] __attribute__((aligned(4)));
static uint8_t obuf[64 + 2 * GUARD + 4] __attribute__((aligned(4)));

/* Bytes [off, off + n) of buf hold want, every other byte of buf is FILL. */
static int placed(const uint8_t *buf, size_t size, size_t off, const uint8_t *want, size_t n) {
    for (size_t i = 0; i < size; i++) {
        if (i >= off && i < off + n) continue;
        if (buf[i] != FILL) return 0;
    }
    return memeq(buf + off, want, n);
}
static uint8_t *put(uint8_t *buf, size_t size, size_t off, const uint8_t *src, size_t n) {
    memset(buf, FILL, size);
    memcpy(buf + GUARD + off, src, n);
    return buf + GUARD + off;
}
static uint8_t *put_msg(size_t off, const uint8_t *m, size_t n) {
    uint8_t *p = put(mbuf, sizeof mbuf, off, m, n);
    return n ? p : NULL;
}
#define MSG(v) (ed25519_msgs + (v)->msg)
#define UNCHANGED(buf, off, src, n) placed(buf, sizeof buf, GUARD + (off), src, n)

static uint32_t tag_of(uint32_t source, uint32_t id) { return source << 16 | id; }

static void run_pubkey(const struct ed25519_sign_vec *v, size_t so, size_t oo, uint32_t tag) {
    uint8_t *seed = put(ibuf, sizeof ibuf, so, v->seed, 32);
    memset(obuf, FILL, sizeof obuf);
    m0c_ed25519_pubkey(obuf + GUARD + oo, seed);
    check(UNCHANGED(obuf, oo, v->pk, 32), "pubkey", tag, (uint32_t)(so << 4 | oo));
    check(UNCHANGED(ibuf, so, v->seed, 32), "pubkey seed unchanged", tag, 0);
}
static void run_sign(const struct ed25519_sign_vec *v, size_t ko, size_t mo, size_t oo,
                     uint32_t tag) {
    uint8_t key[64];
    memcpy(key, v->seed, 32);
    memcpy(key + 32, v->pk, 32);
    uint8_t *sk = put(ibuf, sizeof ibuf, ko, key, 64);
    const uint8_t *m = put_msg(mo, MSG(v), v->len);
    memset(obuf, FILL, sizeof obuf);
    m0c_ed25519_sign(obuf + GUARD + oo, m, v->len, sk);
    check(UNCHANGED(obuf, oo, v->sig, 64), "sign", tag, (uint32_t)(ko << 8 | mo << 4 | oo));
    check(UNCHANGED(ibuf, ko, key, 64) && UNCHANGED(mbuf, mo, MSG(v), v->len),
          "sign inputs unchanged", tag, 0);
}
static void run_verify(const struct ed25519_verify_vec *v, size_t so, size_t mo, size_t ko,
                       uint32_t tag) {
    const uint8_t *sig = put(ibuf, sizeof ibuf, so, v->sig, 64);
    const uint8_t *pk = put(kbuf, sizeof kbuf, ko, v->pk, 32);
    const uint8_t *m = put_msg(mo, MSG(v), v->len);
    int r = m0c_ed25519_verify(sig, m, v->len, pk);
    check(r == v->expect, "verify", tag, (uint32_t)r);
    check(UNCHANGED(ibuf, so, v->sig, 64) && UNCHANGED(kbuf, ko, v->pk, 32) &&
          UNCHANGED(mbuf, mo, MSG(v), v->len), "verify inputs unchanged", tag, 0);
}

/* Every vector once; the offsets cycle through the combinations. */
static uint32_t n_pubkey;
static void test_vectors(void) {
    for (unsigned i = 0; i < ED25519_SIGN_COUNT; i++) {
        const struct ed25519_sign_vec *v = &ed25519_sign_vecs[i];
        uint32_t tag = tag_of(v->source, v->id);
        if (v->derived) {
            run_pubkey(v, i & 3, (i >> 2) & 3, tag);
            n_pubkey++;
        }
        run_sign(v, i & 3, (i >> 2) & 3, (i >> 4) & 3, tag);
    }
    for (unsigned i = 0; i < ED25519_VERIFY_COUNT; i++) {
        const struct ed25519_verify_vec *v = &ed25519_verify_vecs[i];
        run_verify(v, i & 3, (i >> 2) & 3, (i >> 4) & 3, tag_of(v->source, v->id));
    }
}

/* All alignments: pubkey and sign on RFC 8032 test 3 (sign vector 2), verify on its signature
 * (verify vector 2). */
static void test_alignment(void) {
    for (size_t a = 0; a < 4; a++)
        for (size_t b = 0; b < 4; b++) {
            run_pubkey(&ed25519_sign_vecs[2], a, b, 0xa1);
            for (size_t c = 0; c < 4; c++) {
                run_sign(&ed25519_sign_vecs[2], a, b, c, 0xa2);
                run_verify(&ed25519_verify_vecs[2], a, b, c, 0xa3);
            }
        }
}

/* Overlaps in one region with guard bytes on both sides. Every byte outside the output must
 * keep its value at entry. */
static uint8_t region[GUARD + ED25519_REGION_LEN + GUARD] __attribute__((aligned(4)));
static uint8_t *R = region + GUARD;
static uint8_t at_entry[ED25519_REGION_LEN];
static void region_init(void) {
    memset(region, FILL, sizeof region);
    for (int i = 0; i < ED25519_REGION_LEN; i++) R[i] = ED25519_REGION(i);
    memcpy(R + ED25519_SK_OFF, ed25519_region_sk, 64);
    memcpy(at_entry, R, ED25519_REGION_LEN);
}
static int rest_ok(int o, int n) {
    for (int i = -GUARD; i < ED25519_REGION_LEN + GUARD; i++) {
        if (i >= o && i < o + n) continue;
        uint8_t e = (i < 0 || i >= ED25519_REGION_LEN) ? FILL : at_entry[i];
        if (R[i] != e) return 0;
    }
    return 1;
}
static void test_overlap(void) {
    /* pubkey: seed at R + 64 (RFC 8032 test 1), pk at R + 64 + d for d in -32..32. */
    for (int d = -32; d <= 32; d++) {
        region_init();
        int o = ED25519_SK_OFF + d;
        m0c_ed25519_pubkey(R + o, R + ED25519_SK_OFF);
        check(memeq(R + o, ed25519_region_sk + 32, 32), "overlap pubkey", (uint32_t)d, 0);
        check(rest_ok(o, 32), "overlap pubkey other bytes", (uint32_t)d, 0);
    }
    /* sign: sk at R + 64, message of 48 bytes at R + 64 + dm, sig over sk, its public-key half,
     * the message, a byte of each, and away from both. */
    for (int j = 0; j < ED25519_SIGN_DM_COUNT; j++) {
        int mo = ED25519_SK_OFF + ed25519_sign_dm[j];
        const int outs[] = {ED25519_SK_OFF, ED25519_SK_OFF + 32, mo, mo + 16, 40, 80, 0, 192};
        for (unsigned k = 0; k < sizeof outs / sizeof outs[0]; k++) {
            int o = outs[k];
            if (o < 0 || o + 64 > ED25519_REGION_LEN) continue;
            region_init();
            m0c_ed25519_sign(R + o, R + mo, ED25519_OV_MSG_LEN, R + ED25519_SK_OFF);
            uint32_t tag = (uint32_t)j << 8 | (uint32_t)o;
            check(memeq(R + o, ed25519_sign_overlap[j], 64), "overlap sign", tag, 0);
            check(rest_ok(o, 64), "overlap sign other bytes", tag, 0);
        }
    }
    /* verify: sig, m and pk inside one buffer V = M || sig. */
    static uint8_t V[sizeof ed25519_verify_region];
    for (unsigned j = 0; j < ED25519_VERIFY_OVERLAP_COUNT; j++) {
        const struct ed25519_overlap_vec *c = &ed25519_verify_overlap[j];
        memcpy(V, ed25519_verify_region, sizeof V);
        int r = m0c_ed25519_verify(V + c->sig, c->len ? V + c->msg : NULL, c->len, V + c->pk);
        check(r == c->expect, "overlap verify", j, (uint32_t)r);
        check(memeq(V, ed25519_verify_region, sizeof V), "overlap verify unchanged", j, 0);
    }
}

/* AAPCS (r4-r11, sp) and the stack bound of each function, from the caller's view, and for
 * pubkey and sign the clearing (Call.Wiped): raw r0, r1-r3, r12 and LR zero, N0 Z1 C1 V0, the
 * window below the 36 bytes of saved registers zero, and the saved registers r8-r11, r4-r7 and
 * the entry LR in that order above it. Verify returns 0 or -1 as the raw 32-bit pattern. */
#define SAVED 36
static const uint32_t sentinels[8] = {0x88888888u, 0x99999999u, 0xaaaaaaaau, 0xbbbbbbbbu,
                                      0x44444444u, 0x55555555u, 0x66666666u, 0x77777777u};
static uint32_t peak[3];
/* The LR check_call8 passes: the address after its `blx r12` (0x47e0), with the Thumb bit. The
 * call returned, so its return PC was this LR with the Thumb bit cleared. */
static uint32_t entry_lr(void) {
    const uint16_t *p = (const uint16_t *)((uint32_t)check_call8 & ~1u);
    while (*p != 0x47e0u) p++;
    return (uint32_t)(p + 1) | 1u;
}
static void abi_call(int f, void *fn, const uint32_t args[8], uint32_t bound, int expect,
                     uint32_t tag) {
    uint32_t res[2];
    uint32_t r = (uint32_t)check_call8(fn, args, res);   /* fn's raw r0 */
    if (f == 2) check(r == (uint32_t)expect, "abi verify raw r0", tag, r);
    check(res[0] == 0, "abi callee-saved regs", tag, res[0]);
    check(res[1] <= bound, "stack bound", tag, res[1]);
    if (res[1] > peak[f]) peak[f] = res[1];
    if (f < 2) {
        check(r == 0, "abi raw r0 zero", tag, r);
        check(cc8_volatile[0] == 0 && cc8_volatile[1] == 0 && cc8_volatile[2] == 0 &&
              cc8_volatile[3] == 0, "abi r1-r3 r12 zero", tag, cc8_volatile[0] |
              cc8_volatile[1] | cc8_volatile[2] | cc8_volatile[3]);
        check(cc8_volatile[4] == 0, "abi lr zero", tag, cc8_volatile[4]);
        check(cc8_volatile[5] >> 28 == 0x6u, "abi NZCV 0110", tag, cc8_volatile[5]);
    }
    for (unsigned i = 0; i < SNAP_WORDS; i++) {
        uint32_t below = (SNAP_WORDS - i) * 4;   /* bytes below the call-site SP */
        if (below > bound) check(stack_snapshot[i] == 0xa5a5a5a5u, "stack untouched", tag, below);
        else if (f == 2) continue;
        else if (below > SAVED) check(stack_snapshot[i] == 0, "stack cleared", tag, below);
        else if (below > 4) check(stack_snapshot[i] == sentinels[(SAVED - below) / 4],
                                  "saved registers", tag, below);
        else check(stack_snapshot[i] == entry_lr(), "saved entry LR", tag, stack_snapshot[i]);
    }
}
static void test_abi(void) {
    /* RFC 8032 tests 1 (n = 0), 2, 3, 1024 (n = 1023) and SHA(abc), and generated n = 47 */
    static const uint16_t sv[] = {0, 1, 2, 3, 4, 9};
    static const uint16_t vv[] = {0, 3, 5, 40};  /* RFC 1, RFC 1024, two rejections */
    for (unsigned w = 0; w < sizeof sv / sizeof sv[0]; w++) {
        const struct ed25519_sign_vec *v = &ed25519_sign_vecs[sv[w]];
        uint32_t args[8] = {0};
        uint8_t *seed = put(ibuf, sizeof ibuf, 1, v->seed, 32);
        memset(obuf, FILL, sizeof obuf);
        args[0] = (uint32_t)(obuf + GUARD + 3);
        args[1] = (uint32_t)seed;
        abi_call(0, (void *)m0c_ed25519_pubkey, args, 1060, 0, w);
        check(UNCHANGED(obuf, 3, v->pk, 32), "abi pubkey output", w, 0);
        memcpy(seed + 32, v->pk, 32);
        memset(obuf, FILL, sizeof obuf);
        args[0] = (uint32_t)(obuf + GUARD + 3);
        args[1] = (uint32_t)put_msg(2, MSG(v), v->len);
        args[2] = v->len;
        args[3] = (uint32_t)seed;
        abi_call(1, (void *)m0c_ed25519_sign, args, 1260, 0, w);
        check(UNCHANGED(obuf, 3, v->sig, 64), "abi sign output", w, 0);
    }
    for (unsigned w = 0; w < sizeof vv / sizeof vv[0]; w++) {
        const struct ed25519_verify_vec *v = &ed25519_verify_vecs[vv[w]];
        uint32_t args[8] = {0};
        args[0] = (uint32_t)put(ibuf, sizeof ibuf, 1, v->sig, 64);
        args[1] = (uint32_t)put_msg(2, MSG(v), v->len);
        args[2] = v->len;
        args[3] = (uint32_t)put(kbuf, sizeof kbuf, 3, v->pk, 32);
        abi_call(2, (void *)m0c_ed25519_verify, args, 1764, v->expect, w);
    }
}

int main(void) {
    test_vectors();
    test_alignment();
    test_overlap();
    test_abi();
    semihost_write0("vectors: pubkey ");
    put_hex(n_pubkey);
    semihost_write0(", sign ");
    put_hex(ED25519_SIGN_COUNT);
    semihost_write0(", verify ");
    put_hex(ED25519_VERIFY_COUNT);
    semihost_write0(" (accept ");
    put_hex(ED25519_ACCEPT_COUNT);
    semihost_write0(")\npeak stack bytes: pubkey ");
    put_hex(peak[0]);
    semihost_write0(", sign ");
    put_hex(peak[1]);
    semihost_write0(", verify ");
    put_hex(peak[2]);
    semihost_write0("\n");
    semihost_write0(failures ? "RESULT: FAIL " : "RESULT: PASS ");
    put_hex((uint32_t)checks);
    semihost_write0(" checks\n");
    return failures != 0;
}
