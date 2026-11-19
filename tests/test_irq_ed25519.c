/* Interrupt test of m0c_ed25519_pubkey, m0c_ed25519_sign and m0c_ed25519_verify (QEMU microbit
 * with -icount), linked once with each build. Test image only.
 * RFC 8032 section 7.1 test 2 (pubkey, sign, verify) and a rejected signature (verify) are
 * computed without interrupts and checked, then with SysTick exceptions at each of the first and
 * last instructions of each call and periodically, while the handler overwrites the stack below
 * the interrupted SP (tests/irq.c, tests/irq.S); every result must equal the uninterrupted one.
 * Also with pk over seed (pubkey) and sig over sk (sign). Pubkey and sign return void: their r0
 * is not compared (irq_void). */
#include "irq.h"
#include "m0crypto/ed25519.h"
#include "ed25519_vectors.h"

extern const char irq_end_m0c_ed25519_pubkey[], irq_end_m0c_ed25519_sign[],
    irq_end_m0c_ed25519_verify[];

/* The bytes each entry's prologue puts on the stack: 36 saved, then its frame. */
#define PUBKEY_FRAME (36 + 272)
#define SIGN_FRAME (36 + 472)
#define VERIFY_FRAME (36 + 888)

static const struct ed25519_sign_vec *const sv = &ed25519_sign_vecs[1];        /* RFC test 2 */
static const struct ed25519_verify_vec *const accept = &ed25519_verify_vecs[1];  /* RFC test 2 */
static const struct ed25519_verify_vec *const reject = &ed25519_verify_vecs[5];  /* R bit flipped */

static struct {
    uint8_t g0[8];
    uint8_t out[64];
    uint8_t g1[8];
} io __attribute__((aligned(4)));
static uint8_t sk[64], vsig[64], vpk[32];
static const struct ed25519_verify_vec *vv;
static int inplace;

static void setup_pubkey(void) {
    memset(&io, 0x5a, sizeof io);
    if (inplace) memcpy(io.out, sv->seed, 32);
}
static void setup_sign(void) {
    memset(&io, 0x5a, sizeof io);
    if (inplace) memcpy(io.out, sk, 64);
}
static void setup_verify(void) {
    memcpy(vsig, vv->sig, 64);
    memcpy(vpk, vv->pk, 32);
}

static const uint32_t periods[] = {61, 251, 1021, 4093};
#define NP (sizeof periods / sizeof periods[0])

int main(void) {
    const uint8_t *m = ed25519_msgs + sv->msg;
    memcpy(sk, sv->seed, 32);
    memcpy(sk + 32, sv->pk, 32);
    irq_init();
    irq_calls = 1;
    irq_void = 1;

    setup_pubkey();
    m0c_ed25519_pubkey(io.out, sv->seed);
    check(memeq(io.out, sv->pk, 32), "pubkey vector", 0, 0);
    irq_target("m0c_ed25519_pubkey", (const void *)m0c_ed25519_pubkey,
               irq_end_m0c_ed25519_pubkey, PUBKEY_FRAME);
    for (inplace = 0; inplace < 2; inplace++) {
        uint32_t a[8] = {(uint32_t)io.out, inplace ? (uint32_t)io.out : (uint32_t)sv->seed,
                         0, 0, 0, 0, 0, 0};
        irq_cover("pubkey", (void *)m0c_ed25519_pubkey, a, setup_pubkey, &io, sizeof io, 0,
                  periods, inplace ? 1 : NP);
    }
    irq_summary();

    inplace = 0;
    setup_sign();
    m0c_ed25519_sign(io.out, m, sv->len, sk);
    check(memeq(io.out, sv->sig, 64), "sign vector", 0, 0);
    irq_target("m0c_ed25519_sign", (const void *)m0c_ed25519_sign, irq_end_m0c_ed25519_sign,
               SIGN_FRAME);
    for (inplace = 0; inplace < 2; inplace++) {
        uint32_t a[8] = {(uint32_t)io.out, (uint32_t)m, sv->len,
                         inplace ? (uint32_t)io.out : (uint32_t)sk, 0, 0, 0, 0};
        irq_cover("sign", (void *)m0c_ed25519_sign, a, setup_sign, &io, sizeof io, 0, periods,
                  inplace ? 1 : NP);
    }
    irq_summary();

    irq_void = 0;
    irq_target("m0c_ed25519_verify", (const void *)m0c_ed25519_verify,
               irq_end_m0c_ed25519_verify, VERIFY_FRAME);
    for (int j = 0; j < 2; j++) {
        vv = j ? reject : accept;
        setup_verify();
        const uint8_t *vm = ed25519_msgs + vv->msg;
        int r = m0c_ed25519_verify(vsig, vm, vv->len, vpk);
        check(r == vv->expect, "verify vector", (uint32_t)j, (uint32_t)r);
        uint32_t a[8] = {(uint32_t)vsig, (uint32_t)vm, vv->len, (uint32_t)vpk, 0, 0, 0, 0};
        irq_cover(j ? "verify reject" : "verify accept", (void *)m0c_ed25519_verify, a,
                  setup_verify, vsig, sizeof vsig, 0, periods, j ? 1 : NP);
    }
    irq_summary();
    return report();
}
