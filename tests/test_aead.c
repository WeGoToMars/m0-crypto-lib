/* On-target tests for ChaCha20-Poly1305 and its Poly1305 core (QEMU microbit or a
 * board). Expected values come from tests/aead_vectors.h (Wycheproof, RFC 8439
 * and pyca/cryptography; see tools/gen_aead_vectors.py). Test image only. */
#include <stddef.h>
#include <stdint.h>
#include "m0crypto/chacha20poly1305.h"
#include "aead_vectors.h"
#include "aead_flag_vectors.h"

void semihost_write0(const char *s);
int check_call8(void *fn, const uint32_t args[8], uint32_t result[2]);
extern uint32_t cc8_volatile[6];   /* r1, r2, r3, r12, lr, APSR as fn returned them */
extern uint32_t cc8_apsr_in;       /* APSR set just before the call */
extern uint32_t cc8_sp;            /* the call-site SP, where the four stacked arguments lie */
extern uint32_t stack_snapshot[128];

/* Internal Poly1305 entry points (src/chacha20poly1305.S): local symbols of the release object,
   defined for this image by tools/test_qemu.sh from their offsets in that object. */
void m0c_poly1305_init(uint32_t ctx[16], const uint8_t key[32]);
void m0c_poly1305_blocks(uint32_t ctx[16], const uint8_t *m, size_t nblocks, uint32_t padbit);
void m0c_poly1305_finish(uint32_t ctx[16], uint8_t tag[16]);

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

static int memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static int allbyte(const uint8_t *a, uint8_t v, size_t n) {
    for (size_t i = 0; i < n; i++) if (a[i] != v) return 0;
    return 1;
}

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

#define V(off) (&vec_blob[(off)])
/* a mod b without a divide instruction (ARMv6-M has none). */
static uint32_t umod(uint32_t a, uint32_t b) {
    while (a >= b) a -= b;
    return a;
}
#define MAXLEN 1024
#define GUARD 8
static uint8_t bufa[MAXLEN + 2 * GUARD + 4];
static uint8_t bufb[MAXLEN + 2 * GUARD + 4];

/* --- Poly1305 core --- */
/* init requires a 4-byte-aligned key (internal contract); copy it to one. */
static void poly_tag(const uint8_t *key, const uint8_t *m, size_t len, int split,
                     uint8_t tag[16]) {
    uint32_t ctx[16];
    uint32_t kw[8];
    uint8_t *k = (uint8_t *)kw, last[16];
    memcpy(k, key, 32);
    m0c_poly1305_init(ctx, k);
    size_t full = len / 16;
    if (split) {
        for (size_t i = 0; i < full; i++) m0c_poly1305_blocks(ctx, m + 16 * i, 1, 1);
    } else {
        m0c_poly1305_blocks(ctx, m, full, 1);
    }
    size_t rem = len % 16;
    if (rem) {   /* RFC 8439 2.5: final partial block gets a 0x01 byte, no 2^128 bit */
        memset(last, 0, 16);
        memcpy(last, m + 16 * full, rem);
        last[rem] = 1;
        m0c_poly1305_blocks(ctx, last, 1, 0);
    }
    m0c_poly1305_finish(ctx, tag);
}

static void test_poly(void) {
    uint8_t tag[16];
    for (unsigned i = 0; i < sizeof poly_vecs / sizeof poly_vecs[0]; i++) {
        const struct poly_vec *p = &poly_vecs[i];
        for (int split = 0; split < 2; split++) {
            poly_tag(V(p->key), V(p->msg), p->len, split, tag);
            check(memeq(tag, V(p->tag), 16), "poly1305 tag", i, (uint32_t)split);
        }
    }
}

/* --- AEAD --- */
enum { M_ALIGNED, M_ODD, M_INPLACE, M_COUNT };

static void run_vec(unsigned vi, const struct aead_vec *v, int mode) {
    const uint8_t *key = V(v->key), *nonce = V(v->nonce), *aad = V(v->aad);
    const uint8_t *pt = V(v->in), *ct = V(v->ct), *tg = V(v->tag);
    size_t len = v->len;
    uint32_t oi = mode == M_ODD ? 3 : 0, oo = mode == M_ODD ? 1 : 0;
    uint8_t *in = bufa + GUARD + oi;
    uint8_t *out = mode == M_INPLACE ? in : bufb + GUARD + oo;
    uint8_t tag[16];
    int r;
    uint32_t id = vi << 4 | (uint32_t)mode;

    if (v->valid) {
        /* encrypt */
        memset(bufa, 0xee, sizeof bufa);
        memset(bufb, 0xee, sizeof bufb);
        memcpy(in, pt, len);
        r = m0c_chacha20poly1305_encrypt(out, tag, in, len, aad, v->aad_len, key, nonce);
        check(r == M0C_OK, "enc ret", id, (uint32_t)r);
        check(memeq(out, ct, len), "enc ct", id, len);
        check(memeq(tag, tg, 16), "enc tag", id, 0);
        check(allbyte(out - GUARD, 0xee, GUARD) && allbyte(out + len, 0xee, GUARD), "enc guard", id, 0);
    }
    /* decrypt of the vector's (ct, tag) */
    memset(bufa, 0xee, sizeof bufa);
    memset(bufb, 0x5a, sizeof bufb);
    memcpy(in, ct, len);
    r = m0c_chacha20poly1305_decrypt(out, tg, in, len, aad, v->aad_len, key, nonce);
    if (v->valid) {
        check(r == M0C_OK, "dec ret", id, (uint32_t)r);
        check(memeq(out, pt, len), "dec pt", id, len);
    } else {
        check(r == M0C_ERR_AUTH, "dec reject ret", id, (uint32_t)r);
        check(mode == M_INPLACE ? memeq(out, ct, len) : allbyte(out, 0x5a, len),
              "dec reject unchanged", id, len);
    }
    if (mode == M_INPLACE) {
        check(allbyte(in - GUARD, 0xee, GUARD) && allbyte(in + len, 0xee, GUARD), "dec guard", id, 0);
    } else {
        check(allbyte(out - GUARD, 0x5a, GUARD) && allbyte(out + len, 0x5a, GUARD), "dec guard", id, 0);
    }
    if (!v->valid || mode != M_ALIGNED) return;

    /* tampering: tag bit, ciphertext byte, aad byte -> reject, out unchanged */
    for (int t = 0; t < 3; t++) {
        uint8_t mtag[16], maad[64];
        size_t alen = v->aad_len;
        const uint8_t *a = aad;
        memcpy(mtag, tg, 16);
        memset(bufb, 0x5a, sizeof bufb);
        memcpy(in, ct, len);
        if (t == 0) {
            mtag[vi & 15] ^= (uint8_t)(1u << (vi & 7));
        } else if (t == 1) {
            if (len == 0) continue;
            in[umod(vi, len)] ^= 0x80;
        } else {
            if (alen == 0 || alen > sizeof maad) continue;
            memcpy(maad, aad, alen);
            maad[umod(vi, alen)] ^= 0x01;
            a = maad;
        }
        r = m0c_chacha20poly1305_decrypt(out, mtag, in, len, a, alen, key, nonce);
        check(r == M0C_ERR_AUTH, "tamper ret", id, (uint32_t)t);
        check(allbyte(bufb, 0x5a, sizeof bufb), "tamper unchanged", id, (uint32_t)t);
    }
}

static void test_aead(void) {
    for (unsigned i = 0; i < sizeof aead_vecs / sizeof aead_vecs[0]; i++) {
        const struct aead_vec *v = &aead_vecs[i];
        if (v->len > MAXLEN) continue;
        for (int m = 0; m < M_COUNT; m++) run_vec(i, v, m);
    }
}

/* Words of stack_snapshot (index i = SP - 512 + 4 i) that must be zero after an
 * AEAD call: AEAD frame CTX/BLK [SP-136, SP-40) = 94..118; the nested ChaCha20 frame
 * [SP-320, SP-180) = 48..83; Poly1305 temporaries [SP-208, SP-180) = 76..83.
 * Both functions now have 36 bytes of saved registers above their cleared frame. */
static uint32_t residue(void) {
    uint32_t n = 0;
    for (int i = 48; i < 83; i++) n += stack_snapshot[i] != 0;
    for (int i = 94; i < 118; i++) n += stack_snapshot[i] != 0;
    return n;
}

static uint32_t peak_enc, peak_dec;

/* Documented register clearing (src/chacha20poly1305.S): a nonempty
 * poly1305_blocks returns r0-r3, r12 and lr zero; poly1305_finish returns r0-r3
 * and r12 zero; the AEAD functions return r1-r3 and r12 zero. */
static uint32_t volatile_nonzero(int with_lr) {
    uint32_t n = 0;
    for (int i = 0; i < 4; i++) n += cc8_volatile[i] != 0;
    if (with_lr) n += cc8_volatile[4] != 0;
    return n;
}

static void test_poly_abi(void) {
    for (unsigned i = 0; i < sizeof poly_vecs / sizeof poly_vecs[0]; i += 7) {
        const struct poly_vec *p = &poly_vecs[i];
        if (p->len < 16) continue;
        uint32_t ctx[16], res[2], args[8] = {0}, kw[8];
        uint8_t tag[16];
        memcpy(kw, V(p->key), 32);
        m0c_poly1305_init(ctx, (const uint8_t *)kw);
        args[0] = (uint32_t)ctx; args[1] = (uint32_t)V(p->msg);
        args[2] = p->len / 16; args[3] = 1;
        int r = check_call8((void *)m0c_poly1305_blocks, args, res);
        check(r == 0 && res[0] == 0, "abi blocks regs", i, res[0]);
        check(volatile_nonzero(1) == 0, "abi blocks r1-r3 r12 lr cleared", i, volatile_nonzero(1));
        args[0] = (uint32_t)ctx; args[1] = (uint32_t)tag;
        r = check_call8((void *)m0c_poly1305_finish, args, res);
        check(r == 0 && res[0] == 0, "abi finish regs", i, res[0]);
        check(volatile_nonzero(0) == 0, "abi finish r1-r3 r12 cleared", i, volatile_nonzero(0));
    }
}

static void test_abi(void) {
    static const unsigned pick[] = {0, 1, 5, 40, 120, 200, 300, 330, 350};
    for (unsigned j = 0; j < sizeof pick / sizeof pick[0]; j++) {
        unsigned vi = pick[j];
        if (vi >= sizeof aead_vecs / sizeof aead_vecs[0]) continue;
        const struct aead_vec *v = &aead_vecs[vi];
        if (v->len > MAXLEN) continue;
        uint8_t tag[16];
        uint32_t res[2], args[8];
        memcpy(bufa, V(v->in), v->len);
        args[0] = (uint32_t)bufb; args[1] = (uint32_t)tag; args[2] = (uint32_t)bufa;
        args[3] = v->len; args[4] = (uint32_t)V(v->aad); args[5] = v->aad_len;
        args[6] = (uint32_t)V(v->key); args[7] = (uint32_t)V(v->nonce);
        int r;
        if (v->valid) {
            r = check_call8((void *)m0c_chacha20poly1305_encrypt, args, res);
            check(r == M0C_OK, "abi enc ret", vi, (uint32_t)r);
            check(res[0] == 0, "abi enc regs", vi, res[0]);
            check(residue() == 0, "abi enc frame cleared", vi, residue());
            check(volatile_nonzero(0) == 0, "abi enc r1-r3 r12 cleared", vi, volatile_nonzero(0));
            if (res[1] > peak_enc) peak_enc = res[1];
        }
        memcpy(bufa, V(v->ct), v->len);
        args[1] = (uint32_t)V(v->tag);
        r = check_call8((void *)m0c_chacha20poly1305_decrypt, args, res);
        check(r == (v->valid ? M0C_OK : M0C_ERR_AUTH), "abi dec ret", vi, (uint32_t)r);
        check(res[0] == 0, "abi dec regs", vi, res[0]);
        check(residue() == 0, "abi dec frame cleared", vi,
              residue());
        check(volatile_nonzero(0) == 0, "abi dec r1-r3 r12 cleared", vi, volatile_nonzero(0));
        /* SP-160 = word 88: the nested ChaCha20 call saves the decrypt's r5 there.
         * After a successful verify it must not hold the expected tag's last byte. */
        if (r == M0C_OK)   /* only an accepted decrypt calls ChaCha20 */
            check(stack_snapshot[88] == 0, "abi dec saved r5 cleared", vi, stack_snapshot[88]);
        if (res[1] > peak_dec) peak_dec = res[1];
    }
}

/* Registers and flags at return (Aead.RetPost), through check_call8 with r12 = the function
 * pointer and each seed in turn as the flags at entry: r1-r3 and r12 zero and NZCV 0110 on
 * every path. C7 encrypt and C8 decrypt on the RFC 8439 2.8.2 vector and the boundary vectors
 * (lengths 0, 1, 64, 65, AAD 0 and 13); C9 decrypt with a flipped tag bit, in place and with
 * separate buffers: r0 = M0C_ERR_AUTH, out and its guard bytes unchanged. */
static void abi_flags(const char *what, uint32_t r, uint32_t want, uint32_t res0, uint32_t id) {
    check(r == want, what, r, id);
    check(res0 == 0, "flags case regs", res0, id);
    check(volatile_nonzero(0) == 0, "flags case r1-r3 r12 cleared", id, volatile_nonzero(0));
    check(cc8_volatile[5] >> 28 == 0x6, "flags at return", cc8_volatile[5], id);
}

static void flags_vec(uint32_t id, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                      size_t alen, const uint8_t *pt, size_t len, const uint8_t *ct,
                      const uint8_t *tg) {
    static const uint32_t seeds[] = {0x00000000u, 0xf0000000u};
    for (unsigned si = 0; si < sizeof seeds / sizeof seeds[0]; si++) {
        uint32_t sid = id << 4 | si, res[2], r;
        uint8_t tag[16], bad[16];
        uint8_t *in = bufa + GUARD + 3, *out = bufb + GUARD + 1;
        uint32_t args[8] = {(uint32_t)out, (uint32_t)tag, (uint32_t)in, (uint32_t)len,
                            (uint32_t)aad, (uint32_t)alen, (uint32_t)key, (uint32_t)nonce};
        /* C7 */
        memset(bufa, 0xee, sizeof bufa);
        memset(bufb, 0xee, sizeof bufb);
        memcpy(in, pt, len);
        cc8_apsr_in = seeds[si];
        r = (uint32_t)check_call8((void *)m0c_chacha20poly1305_encrypt, args, res);
        abi_flags("C7 enc ret", r, M0C_OK, res[0], sid);
        check(memeq(out, ct, len) && memeq(tag, tg, 16), "C7 enc ct and tag", sid, (uint32_t)len);
        /* C8 */
        memset(bufb, 0x5a, sizeof bufb);
        memcpy(in, ct, len);
        args[1] = (uint32_t)tg;
        cc8_apsr_in = seeds[si];
        r = (uint32_t)check_call8((void *)m0c_chacha20poly1305_decrypt, args, res);
        abi_flags("C8 dec ret", r, M0C_OK, res[0], sid);
        check(memeq(out, pt, len), "C8 dec pt", sid, (uint32_t)len);
        /* C9 */
        memcpy(bad, tg, 16);
        bad[(id + si) & 15] ^= 0x10;
        args[1] = (uint32_t)bad;
        for (int inplace = 0; inplace < 2; inplace++) {
            memset(bufa, 0xee, sizeof bufa);
            memset(bufb, 0x5a, sizeof bufb);
            memcpy(in, ct, len);
            args[0] = inplace ? (uint32_t)in : (uint32_t)out;
            cc8_apsr_in = seeds[si];
            r = (uint32_t)check_call8((void *)m0c_chacha20poly1305_decrypt, args, res);
            abi_flags("C9 reject ret", r, (uint32_t)M0C_ERR_AUTH, res[0], sid << 1 | (uint32_t)inplace);
            check(inplace ? allbyte(bufa, 0xee, GUARD + 3) && memeq(in, ct, len) &&
                            allbyte(in + len, 0xee, sizeof bufa - GUARD - 3 - len)
                          : allbyte(bufb, 0x5a, sizeof bufb),
                  "C9 reject out and guards unchanged", sid << 1 | (uint32_t)inplace, (uint32_t)len);
        }
    }
    cc8_apsr_in = 0;
}

static void test_flags(void) {
    const struct aead_vec *v = &aead_vecs[0];   /* RFC 8439 2.8.2 */
    check(v->source == 0 && v->valid && v->len == 114 && v->aad_len == 12, "rfc 2.8.2 vector", 0, 0);
    flags_vec(0, V(v->key), V(v->nonce), V(v->aad), v->aad_len, V(v->in), v->len, V(v->ct), V(v->tag));
    uint8_t key[32], nonce[12], aad[13], pt[FV_MAXLEN];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x40 + i);
    for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)(0x70 + i);
    for (int i = 0; i < 13; i++) aad[i] = (uint8_t)(0xa0 + i);
    for (int i = 0; i < FV_MAXLEN; i++) pt[i] = (uint8_t)(7 * i + 1);
    for (unsigned i = 0; i < sizeof flag_vecs / sizeof flag_vecs[0]; i++) {
        const struct flag_vec *f = &flag_vecs[i];
        flags_vec(i + 1, key, nonce, aad, f->aad_len, pt, f->len, f->ct, f->tag);
    }
}

/* C10, C11: decryption of the RFC 8439 2.8.2 vector with `tag` in the code (base + 0x38, base
 * = m0c_chacha20_xor) and on the four stacked argument words (the call-site SP, learnt from a
 * first call at the same depth and checked after the second): rejected, out unchanged,
 * r1-r3 and r12 zero, NZCV 0110. Prints the tag address and its 16 bytes. */
static void put_bytes(const uint8_t *p, size_t n) {
    char b[3] = "00";
    for (size_t i = 0; i < n; i++) {
        b[0] = "0123456789abcdef"[p[i] >> 4];
        b[1] = "0123456789abcdef"[p[i] & 15];
        semihost_write0(b);
    }
}

static void tag_outside(const char *what, int on_args) {
    const struct aead_vec *v = &aead_vecs[0];
    uint8_t *in = bufa + GUARD, *out = bufb + GUARD;
    const uint8_t *tagp = (const uint8_t *)(((uint32_t)(void *)m0c_chacha20_xor & ~1u) + 0x38);
    uint32_t args[8] = {(uint32_t)out, 0, (uint32_t)in, v->len, (uint32_t)V(v->aad), v->aad_len,
                        (uint32_t)V(v->key), (uint32_t)V(v->nonce)}, res[2], r = 0;
    uint8_t seen[16];
    for (int pass = 0; pass < 2; pass++) {
        if (on_args) tagp = pass ? (const uint8_t *)cc8_sp : V(v->tag);
        else if (!pass) continue;
        memset(bufa, 0xee, sizeof bufa);
        memset(bufb, 0x5a, sizeof bufb);
        memcpy(in, V(v->ct), v->len);
        args[1] = (uint32_t)tagp;
        /* the bytes `tag` names during the call: code, or args[4..7] little-endian */
        for (int i = 0; i < 16; i++)
            seen[i] = on_args ? (uint8_t)(args[4 + i / 4] >> (8 * (i % 4))) : tagp[i];
        r = (uint32_t)check_call8((void *)m0c_chacha20poly1305_decrypt, args, res);
    }
    if (on_args) check(cc8_sp == (uint32_t)tagp, "C11 tag is the call-site SP", cc8_sp, (uint32_t)tagp);
    abi_flags(what, r, (uint32_t)M0C_ERR_AUTH, res[0], (uint32_t)tagp);
    check(allbyte(bufb, 0x5a, sizeof bufb), "tag outside: out unchanged", (uint32_t)tagp, 0);
    semihost_write0(what);
    semihost_write0(": tag ");
    put_hex((uint32_t)tagp);
    semihost_write0(" bytes ");
    put_bytes(seen, 16);
    semihost_write0("\n");
}

int main(void) {
    test_poly();
    test_flags();
    tag_outside("C10 tag in code", 0);
    tag_outside("C11 tag on stacked args", 1);
    test_poly_abi();
    test_aead();
    test_abi();
    semihost_write0("peak stack bytes: enc ");
    put_hex(peak_enc);
    semihost_write0(" dec ");
    put_hex(peak_dec);
    semihost_write0("\n");
    semihost_write0(failures ? "RESULT: FAIL " : "RESULT: PASS ");
    put_hex((uint32_t)checks);
    semihost_write0(" checks\n");
    return failures != 0;
}
