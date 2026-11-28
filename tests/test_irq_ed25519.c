/* Interrupt test of m0c_ed25519_pubkey, m0c_ed25519_sign and m0c_ed25519_verify (QEMU microbit
 * with -icount), linked once with each build. Test image only.
 * RFC 8032 section 7.1 test 2 (pubkey, sign, verify) and a rejected signature (verify) are
 * computed without interrupts and checked, then with SysTick exceptions at each of the first and
 * last instructions of each call and periodically, while the handler overwrites the stack below
 * the interrupted SP (tests/irq.c, tests/irq.S); every result must equal the uninterrupted one.
 * Also with pk over seed (pubkey) and sig over sk (sign). Pubkey and sign return void with the
 * return of the proofs' Call.Wiped: raw r0, r1-r3, r12 and LR zero and N0 Z1 C1 V0, checked on an
 * uninterrupted call and on the last interrupted one; every interrupted call's raw r0, r1-r3,
 * r12, LR and APSR equal the uninterrupted call's (irq_cover).
 *
 * Recorded apart from those checks (schedule-specific): one exception inside each wipe loop and
 * one in each epilogue after SP is raised. The exception frame stays in the stack below the
 * interrupted SP, so check_call8's snapshot gives the injection PC and SP; the line also gives
 * the nonzero words of the lower window after the return. Proofs put the window wipe on the
 * uninterrupted comparison run only: an exception after SP is raised writes into the window. */
#include "irq.h"
#include "m0crypto/ed25519.h"
#include "ed25519_vectors.h"

extern const char irq_end_m0c_ed25519_pubkey[], irq_end_m0c_ed25519_sign[],
    irq_end_m0c_ed25519_verify[];
/* check_call8 is built with CC8_BYTES = 2048 here: word i is at SP - 2048 + 4 i. */
#define SNAP_WORDS 512
extern uint32_t stack_snapshot[SNAP_WORDS];
uint32_t irq_probe(void);   /* tests/irq.S: returns SYST_CVR */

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

/* The modeled return registers and flags of pubkey and sign (Call.Wiped). */
static void wiped_vol(const char *what, uint32_t tag) {
    check(cc8_volatile[0] == 0 && cc8_volatile[1] == 0 && cc8_volatile[2] == 0 &&
          cc8_volatile[3] == 0 && cc8_volatile[4] == 0, what, tag,
          cc8_volatile[0] | cc8_volatile[1] | cc8_volatile[2] | cc8_volatile[3] | cc8_volatile[4]);
    check(cc8_volatile[5] >> 28 == 0x6u, what, tag, cc8_volatile[5]);
}
static void wiped_call(const char *what, void *fn, const uint32_t a[8], void (*setup)(void)) {
    uint32_t res[2];
    setup();
    uint32_t r = (uint32_t)check_call8(fn, a, res);
    check(r == 0 && res[0] == 0, what, r, res[0]);
    wiped_vol(what, 0);
}

#define SYST_CSR (*(volatile uint32_t *)0xE000E010)
#define SYST_RVR (*(volatile uint32_t *)0xE000E014)
#define SYST_CVR (*(volatile uint32_t *)0xE000E018)
#define ICSR (*(volatile uint32_t *)0xE000ED04)
#define TICKS_MAX 0x00ffffffu
static void timer_count(void) { SYST_CSR = 0; SYST_RVR = TICKS_MAX; SYST_CVR = 0; SYST_CSR = 5; }
static void timer_stop(void) { SYST_CSR = 0; ICSR = 0x02000000u; }
static uint32_t pre, post;   /* SysTick ticks of check_call8 before and after the call */
static void overhead(void) {
    uint32_t args[8] = {0}, res[2];
    timer_count();
    uint32_t c = (uint32_t)check_call8((void *)irq_probe, args, res);
    uint32_t after = SYST_CVR;
    timer_stop();
    pre = TICKS_MAX - c;
    post = c - after;
}
/* The `stm r0!, {r1, r2}; subs r3, #1; bne` loop of the function at fn. */
static uint32_t wipe_loop(const void *fn, const void *end) {
    for (const uint16_t *h = (const uint16_t *)((uint32_t)fn & ~1u); (const void *)(h + 2) < end; h++)
        if (h[0] == 0xc006u && h[1] == 0x3b01u && h[2] == 0xd1fcu) return (uint32_t)h;
    return 0;
}

/* The SysTick ticks of fn(a) itself. check_call8's peak scan runs one more instruction for each
 * stack word the call changed. */
static uint32_t call_ticks(void *fn, const uint32_t a[8], void (*setup)(void)) {
    uint32_t res[2];
    setup();
    timer_count();
    (void)check_call8(fn, a, res);
    uint32_t ticks = TICKS_MAX - SYST_CVR;
    timer_stop();
    uint32_t changed = 0;
    for (unsigned i = 0; i < SNAP_WORDS; i++) changed += stack_snapshot[i] != 0xa5a5a5a5u;
    return ticks - pre - post - changed;
}

/* One SysTick exception `back` ticks before the return of fn(a) (fn runs d ticks). The handler
 * reloads SysTick with irq.c's armed period, which is 0 before the first irq_cover, so no second
 * exception follows. The result is checked like an interrupted call. The exception frame
 * (r0-r3, r12, LR, PC in the function, xPSR with the Thumb bit) gives the injection PC (0 if none
 * is found) and the interrupted SP below the call-site SP; nz counts the nonzero words of the
 * lower `window - 36` bytes of the window after the return. */
static uint32_t inject(const char *what, void *fn, const void *end, const uint32_t a[8],
                       void (*setup)(void), const void *want, size_t len, uint32_t window,
                       uint32_t d, uint32_t back, uint32_t *sp, uint32_t *nz) {
    uint32_t res[2];
    setup();
    SYST_CSR = 0;
    SYST_RVR = pre + d - back;
    SYST_CVR = 0;
    ICSR = 0x02000000u;
    SYST_CSR = 7;
    uint32_t r = (uint32_t)check_call8(fn, a, res);
    timer_stop();
    check(memeq(io.out, want, len) && r == 0 && res[0] == 0, what, r, res[0]);
    wiped_vol(what, back);
    uint32_t lo = (uint32_t)fn & ~1u, hi = (uint32_t)end & ~1u, pc = 0;
    *sp = 0;
    for (unsigned i = 0; i + 8 <= SNAP_WORDS; i++)
        if (stack_snapshot[i + 6] >= lo && stack_snapshot[i + 6] < hi &&
            (stack_snapshot[i + 7] >> 24 & 1)) {
            pc = stack_snapshot[i + 6];
            *sp = (SNAP_WORDS - i) * 4 - 32 - (stack_snapshot[i + 7] >> 9 & 1) * 4;
        }
    *nz = 0;
    for (unsigned i = SNAP_WORDS - window / 4; i < SNAP_WORDS - 9; i++) *nz += stack_snapshot[i] != 0;
    return pc;
}
static void record(const char *name, const char *where, uint32_t pc, uint32_t sp, uint32_t nz) {
    semihost_write0("irq ");
    semihost_write0(name);
    semihost_write0(where);
    semihost_write0(": injection PC ");
    put_hex(pc);
    semihost_write0(" (.text + ");
    put_hex(pc - (uint32_t)irq_text_lo);
    semihost_write0("), SP = call-site SP - ");
    put_dec(sp);
    semihost_write0(", lower window nonzero words ");
    put_dec(nz);
    semihost_write0("\n");
}
/* One exception inside the wipe loop, and the first one (latest tick first) in the epilogue after
 * the loop, where SP is above the window: recorded, see the header comment. */
static void observe(const char *name, void *fn, const void *end, const uint32_t a[8],
                    void (*setup)(void), const void *want, size_t len, uint32_t window) {
    uint32_t loop = wipe_loop(fn, end), sp, nz, d = call_ticks(fn, a, setup);
    check(loop != 0, name, 0, 0);
    uint32_t pc = inject(name, fn, end, a, setup, want, len, window, d, 60, &sp, &nz);
    record(name, " wipe loop", pc, sp, nz);
    check(pc - loop < 6 && sp == window, "injection in the wipe loop", pc, sp);
    for (uint32_t back = 1; back < 64; back++) {
        pc = inject(name, fn, end, a, setup, want, len, window, d, back, &sp, &nz);
        if (pc >= loop + 6) {
            record(name, " epilogue", pc, sp, nz);
            check(sp < window - 36, "epilogue injection above the window", pc, sp);
            return;
        }
    }
    check(0, "no injection in the epilogue", (uint32_t)fn, 0);
}

int main(void) {
    const uint8_t *m = ed25519_msgs + sv->msg;
    memcpy(sk, sv->seed, 32);
    memcpy(sk + 32, sv->pk, 32);
    irq_init();
    overhead();
    irq_calls = 1;

    /* Recorded single injections, before the first irq_cover (see inject). */
    {
        uint32_t ap[8] = {(uint32_t)io.out, (uint32_t)sv->seed, 0, 0, 0, 0, 0, 0};
        uint32_t as[8] = {(uint32_t)io.out, (uint32_t)m, sv->len, (uint32_t)sk, 0, 0, 0, 0};
        observe("pubkey", (void *)m0c_ed25519_pubkey, irq_end_m0c_ed25519_pubkey, ap, setup_pubkey,
                sv->pk, 32, 1060);
        observe("sign", (void *)m0c_ed25519_sign, irq_end_m0c_ed25519_sign, as, setup_sign, sv->sig,
                64, 1260);
    }

    setup_pubkey();
    m0c_ed25519_pubkey(io.out, sv->seed);
    check(memeq(io.out, sv->pk, 32), "pubkey vector", 0, 0);
    irq_target("m0c_ed25519_pubkey", (const void *)m0c_ed25519_pubkey,
               irq_end_m0c_ed25519_pubkey, PUBKEY_FRAME);
    for (inplace = 0; inplace < 2; inplace++) {
        uint32_t a[8] = {(uint32_t)io.out, inplace ? (uint32_t)io.out : (uint32_t)sv->seed,
                         0, 0, 0, 0, 0, 0};
        wiped_call("pubkey uninterrupted return", (void *)m0c_ed25519_pubkey, a, setup_pubkey);
        irq_cover("pubkey", (void *)m0c_ed25519_pubkey, a, setup_pubkey, &io, sizeof io, 0,
                  periods, inplace ? 1 : NP);
        wiped_vol("pubkey interrupted return", (uint32_t)inplace);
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
        wiped_call("sign uninterrupted return", (void *)m0c_ed25519_sign, a, setup_sign);
        irq_cover("sign", (void *)m0c_ed25519_sign, a, setup_sign, &io, sizeof io, 0, periods,
                  inplace ? 1 : NP);
        wiped_vol("sign interrupted return", (uint32_t)inplace);
    }
    irq_summary();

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
