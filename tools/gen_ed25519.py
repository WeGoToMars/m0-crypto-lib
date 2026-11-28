#!/usr/bin/env python3
"""Generate src/ed25519_VARIANT.S, the Cortex-M0+ assembly of the Ed25519 release asset.

    python3 -I tools/gen_ed25519.py VARIANT [OUT]     (default: src/ed25519_VARIANT.S)

The asset has two builds, one per variant; each is the release unit
src/m0crypto_ed25519_VARIANT.S. The generated files are checked in;
proofs/tools/check.sh regenerates them and compares. The Lean proofs in proofs/ are
bound to the .text bytes of both units: a change to the emitted instructions or tables
is a new artifact. Helpers live in tools/ed25519/ (asm.py, gen_sha512.py,
edref.py); the field routines come from tools/gen_x25519.py.

Variants (`emit_unit(variant)`): 'compact' and 'fast'. They differ only in the
number of combs of the fixed-base table (2 or 16 combs of 8 entries) and in eight
immediates of the comb recoding and the comb loop; verify is the same code in both.

  pubkey, sign  signed comb with four teeth per comb (Hamburg 2012), 64 constant-time
                lookups, 64/n - 1 doublings, constant-time subtraction of B for even scalars
  verify        right-to-left windowed NAF digits of both scalars, then one interleaved
                double-and-add: width 3 over h with the odd multiples of -A on the stack,
                width 5 over s with the odd multiples of B from flash; RFC 8032 section
                5.1.3 decoding; cofactorless equation
  formulas      extended coordinates, dedicated doubling, mixed and cached addition

C ABI entries (r4-r11 preserved):
  void m0c_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32])
  void m0c_ed25519_sign(uint8_t sig[64], const uint8_t *m, size_t n, const uint8_t sk[64])
       sk = seed || pk, as libsodium; the caller's pk is trusted.
  int  m0c_ed25519_verify(const uint8_t sig[64], const uint8_t *m, size_t n,
                          const uint8_t pk[32])           0 = valid, -1 = invalid
The field routines m0c_fe_mul / m0c_fe_sqr are the frozen X25519 ones.
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'ed25519'))
sys.path.insert(0, str(HERE))

import gen_x25519 as X  # noqa: E402
import safegcd  # noqa: E402
import asm  # noqa: E402
from asm import S, C, P, fop, prologue, epilogue, Frame  # noqa: E402
import gen_sha512 as SHA  # noqa: E402
import edref as ref  # noqa: E402

INV = {'beq': 'bne', 'bne': 'beq', 'bcs': 'bcc', 'bcc': 'bcs', 'bhs': 'blo', 'blo': 'bhs',
       'bmi': 'bpl', 'bpl': 'bmi', 'bge': 'blt', 'blt': 'bge', 'bgt': 'ble', 'ble': 'bgt',
       'bhi': 'bls', 'bls': 'bhi'}


def jump_if(g, cond, target):
    """Conditional branch with unconditional range."""
    over = g.local('j')
    g(f'{INV[cond]} {over}', f'b {target}')
    g.label(over)


# ---------------------------------------------------------------------------
# Field helpers (wrappers around the X25519 bodies) and word utilities
# ---------------------------------------------------------------------------

def emit_field(g):
    X.emit_fe_mul(g)
    X.emit_fe_sqr(g)
    for name, body in (('m0c_fe_add', X.fe_add_body), ('m0c_fe_sub', X.fe_sub_body)):
        g.func(name)
        g('push {lr}')
        body(g)
        g('pop {pc}')
        g.endfunc(name)
    g.func('m0c_fe_canon')                 # r0 = element, reduced in place
    g('push {lr}')
    X.canon_body(g)
    g('pop {pc}')
    g.endfunc('m0c_fe_canon')
    g.func('m0c_fe_eq')                    # r0 = tmp, r1 = a, r2 = b; r0 = 0 iff a == b mod p
    g('push {lr}')
    X.fe_sub_body(g)
    g('subs r0, #32')
    X.canon_body(g)
    g('ldm r0!, {r1-r4}', 'orrs r1, r2', 'orrs r1, r3', 'orrs r1, r4', 'ldm r0!, {r2-r5}',
      'orrs r1, r2', 'orrs r1, r3', 'orrs r1, r4', 'orrs r1, r5', 'movs r0, r1', 'pop {pc}')
    g.endfunc('m0c_fe_eq')
    g.func('m0c_cmov')                     # r0 = dst, r1 = src, r2 = words (even), r3 = 0/-1
    lp = g.local('cmov')
    g('push {lr}')
    g.label(lp)
    g('ldr r4, [r0]', 'ldr r5, [r0, #4]', 'ldm r1!, {r6, r7}', 'eors r6, r4', 'eors r7, r5',
      'ands r6, r3', 'ands r7, r3', 'eors r4, r6', 'eors r5, r7', 'stm r0!, {r4, r5}',
      'subs r2, #2', f'bne {lp}', 'pop {pc}')
    g.endfunc('m0c_cmov')
    g.func('m0c_copy')                     # r0 = dst, r1 = src, r2 = words (even)
    lp = g.local('copy')
    g('push {lr}')
    g.label(lp)
    g('ldm r1!, {r3, r4}', 'stm r0!, {r3, r4}', 'subs r2, #2', f'bne {lp}', 'pop {pc}')
    g.endfunc('m0c_copy')
    g.func('m0c_zero')                     # r0 = dst, r1 = words (even)
    lp = g.local('zero')
    g('push {lr}', 'movs r2, #0', 'movs r3, #0')
    g.label(lp)
    g('stm r0!, {r2, r3}', 'subs r1, #2', f'bne {lp}', 'pop {pc}')
    g.endfunc('m0c_zero')


def call_copy(g, dst, src, words):
    dst(g, 'r0')
    src(g, 'r1')
    g(f'movs r2, #{words}', 'bl m0c_copy')


def call_zero(g, dst, words):
    dst(g, 'r0')
    g(f'movs r1, #{words}', 'bl m0c_zero')


def set_identity(g, pt):
    """Extended point (0, 1, 1, 0) at frame offset pt."""
    call_zero(g, S(pt), 32)
    g.sp_addr('r0', pt)
    g('movs r1, #1', 'str r1, [r0, #32]', 'str r1, [r0, #64]')


# ---------------------------------------------------------------------------
# Exponentiation for decompression
# ---------------------------------------------------------------------------
POW58 = X.INV_CHAIN[:20] + [('sqr', 'T1', 'T1', 2), ('mul', 'DST', 'T1', 'Z')]


def chain_exponent(chain):
    e = {'Z': 1}
    for st in chain:
        e[st[1]] = e[st[2]] << st[3] if st[0] == 'sqr' else e[st[2]] + e[st[3]]
    return e['DST']


assert chain_exponent(POW58) == (ref.p - 5) // 8


def emit_pow(g):
    """m0c_fe_pow(r0 = dst, r1 = src) for the (p - 5) / 8 exponent."""
    name = 'm0c_fe_pow'
    f = Frame()
    for s_ in ('Z', 'T0', 'T1', 'T2', 'T3', 'DST'):
        f.alloc(s_, 32)
    f.alloc('CNT', 4)
    f.alloc('OUT', 4)
    g.func(name)
    prologue(g, f.size)
    g(f'str r0, [sp, #{f["OUT"]}]')
    g.sp_addr('r0', f['Z'])
    g('movs r2, #8', 'bl m0c_copy')

    def steps(chain):
        for st in chain:
            d, a = S(f[st[1]]), S(f[st[2]])
            if st[0] == 'mul':
                fop(g, 'mul', d, a, S(f[st[3]]))
                continue
            n = st[3]
            fop(g, 'sqr', d, a)
            if n > 1:
                lp = g.local('sqrn')
                g(f'movs r0, #{n - 1}', f'str r0, [sp, #{f["CNT"]}]')
                g.label(lp)
                fop(g, 'sqr', d, d)
                g(f'ldr r0, [sp, #{f["CNT"]}]', 'subs r0, #1', f'str r0, [sp, #{f["CNT"]}]')
                jump_if(g, 'bne', lp)

    steps(POW58)
    g(f'ldr r0, [sp, #{f["OUT"]}]')
    g.sp_addr('r1', f['DST'])
    g('movs r2, #8', 'bl m0c_copy')
    epilogue(g, f.size)
    g.endfunc(name)


def emit_inversion(g):
    name = 'm0c_fe_inv'
    g.func(name)
    g('push {r4, lr}', f'sub sp, #{safegcd.FRAME}', f'bl {safegcd.SHARED}',
      f'add sp, #{safegcd.FRAME}', 'pop {r4, pc}')
    g.endfunc(name)
    safegcd.emit_helpers(g, X.canon_body, X.fe_sub_body, X.select_words)


# ---------------------------------------------------------------------------
# Scalars mod L
# ---------------------------------------------------------------------------

def emit_mp_mul(g):
    """m0c_mp_mul(r0 = dst[2n], r1 = a[n], r2 = b[n], r3 = n): schoolbook, row by row."""
    name = 'm0c_mp_mul'
    g.func(name)
    g('push {lr}', 'sub sp, #20', 'str r0, [sp, #0]', 'str r1, [sp, #4]', 'str r2, [sp, #8]',
      'str r3, [sp, #12]', 'lsls r4, r3, #1', 'movs r5, #0')
    zl, outer, inner = g.local('mpz'), g.local('mpo'), g.local('mpi')
    g.label(zl)
    g('stm r0!, {r5}', 'subs r4, #1', f'bne {zl}', 'str r4, [sp, #16]')
    g.label(outer)
    g('ldr r1, [sp, #4]', 'ldr r4, [sp, #16]', 'lsls r5, r4, #2', 'ldr r0, [r1, r5]', 'mov r8, r0',
      'ldr r0, [sp, #0]', 'adds r0, r5', 'mov r11, r0', 'ldr r2, [sp, #8]', 'mov r10, r2',
      'ldr r3, [sp, #12]', 'mov r9, r3', 'movs r0, #0', 'mov r12, r0')
    g.label(inner)
    g('mov r4, r10', 'ldm r4!, {r2}', 'mov r10, r4', 'mov r0, r8')
    X.mul32(g, 'r0', 'r1', 'r2', 'r3', 'r5')
    g('mov r4, r11', 'ldr r2, [r4]', 'movs r3, #0', 'adds r0, r2', 'adcs r1, r3',
      'mov r2, r12', 'adds r0, r2', 'adcs r1, r3',
      'stm r4!, {r0}', 'mov r11, r4', 'mov r12, r1',
      'mov r2, r9', 'subs r2, #1', 'mov r9, r2', f'bne {inner}',
      'mov r4, r11', 'mov r1, r12', 'str r1, [r4]',
      'ldr r4, [sp, #16]', 'adds r4, #1', 'str r4, [sp, #16]', 'ldr r3, [sp, #12]', 'cmp r4, r3',
      f'bne {outer}', 'add sp, #20', 'pop {pc}')
    g.endfunc(name)


def sub_words(g, n, ra, rb, rd):
    """[rd] = [ra] - [rb] over n words; flags hold the final borrow."""
    for i in range(n):
        g(f'ldr r4, [{ra}, #{4 * i}]', f'ldr r5, [{rb}, #{4 * i}]',
          'subs r4, r5' if i == 0 else 'sbcs r4, r5', f'str r4, [{rd}, #{4 * i}]')


def emit_sc_reduce(g):
    """m0c_sc_reduce(r0 = out[8], r1 = in[16]): Barrett (HAC 14.42, b = 2^32, k = 8)."""
    name = 'm0c_sc_reduce'
    f = Frame()
    for s, n in (('OUT', 4), ('IN', 4), ('Q2', 72), ('Q4', 72), ('R', 36), ('T', 36)):
        f.alloc(s, n)
    g.func(name)
    prologue(g, f.size)
    g('str r0, [sp, #0]', 'str r1, [sp, #4]')
    g.sp_addr('r0', f['Q2'])
    g('adds r1, #28')
    g.code_addr('r2', 'm0c_ed_mu')
    g('movs r3, #9', 'bl m0c_mp_mul')
    g.sp_addr('r0', f['Q4'])
    g.sp_addr('r1', f['Q2'] + 36)
    g.code_addr('r2', 'm0c_ed_l9')
    g('movs r3, #9', 'bl m0c_mp_mul')
    g('ldr r1, [sp, #4]')
    g.sp_addr('r2', f['Q4'])
    g.sp_addr('r3', f['R'])
    sub_words(g, 9, 'r1', 'r2', 'r3')
    for _ in range(2):
        g.sp_addr('r1', f['R'])
        g.code_addr('r2', 'm0c_ed_l9')
        g.sp_addr('r3', f['T'])
        sub_words(g, 9, 'r1', 'r2', 'r3')
        g('sbcs r3, r3', 'mvns r3, r3')
        g.sp_addr('r0', f['R'])
        g.sp_addr('r1', f['T'])
        g('movs r2, #8', 'bl m0c_cmov')    # R < 3L < 2^254 fits 8 words; T is taken only without borrow, so T < R
    g('ldr r0, [sp, #0]')
    g.sp_addr('r1', f['R'])
    g('movs r2, #8', 'bl m0c_copy')
    epilogue(g, f.size)
    g.endfunc(name)


def emit_sc_muladd(g):
    """m0c_sc_muladd(r0 = out[8], r1 = k[8], r2 = a[8], r3 = r[8]): (k a + r) mod L."""
    name = 'm0c_sc_muladd'
    g.func(name)
    prologue(g, 72)
    g('str r0, [sp, #0]', 'str r3, [sp, #4]', 'add r0, sp, #8', 'movs r3, #8', 'bl m0c_mp_mul',
      'add r0, sp, #8', 'ldr r1, [sp, #4]')
    for i in range(8):
        g(f'ldr r2, [r0, #{4 * i}]', f'ldr r3, [r1, #{4 * i}]',
          'adds r2, r3' if i == 0 else 'adcs r2, r3', f'str r2, [r0, #{4 * i}]')
    g('movs r3, #0')
    for i in range(8, 16):
        g(f'ldr r2, [r0, #{4 * i}]', 'adcs r2, r3', f'str r2, [r0, #{4 * i}]')
    g('ldr r0, [sp, #0]', 'add r1, sp, #8', 'bl m0c_sc_reduce')
    epilogue(g, 72)
    g.endfunc(name)


# ---------------------------------------------------------------------------
# Encoding and decoding
# ---------------------------------------------------------------------------

def load_bytes32(g, dst_off, src_reg):
    """Frame words at dst_off = 32 little-endian bytes at [src_reg] (any alignment)."""
    for i in range(8):
        X.load_le32(g, 'r4', 'r3', src_reg, 4 * i)
        g.str_sp('r4', dst_off + 4 * i, 'r5')


def store_bytes32(g, dst_reg, src_reg):
    for i in range(8):
        g(f'ldr r1, [{src_reg}, #{4 * i}]', f'strb r1, [{dst_reg}, #{4 * i}]')
        for j in (1, 2, 3):
            g('lsrs r1, r1, #8', f'strb r1, [{dst_reg}, #{4 * i + j}]')


def emit_compress(g):
    """m0c_ge_compress(r0 = out bytes, r1 = extended point)."""
    name = 'm0c_ge_compress'
    f = Frame()
    for s, n in (('OUT', 4), ('PT', 4), ('ZI', 32), ('X', 32), ('Y', 32)):
        f.alloc(s, n)
    g.func(name)
    prologue(g, f.size)
    g('str r0, [sp, #0]', 'str r1, [sp, #4]')
    S(f['ZI'])(g, 'r0')
    P(f['PT'], 64)(g, 'r1')
    g('bl m0c_fe_inv')
    fop(g, 'mul', S(f['X']), P(f['PT'], 0), S(f['ZI']))
    fop(g, 'mul', S(f['Y']), P(f['PT'], 32), S(f['ZI']))
    for s in ('X', 'Y'):
        g.sp_addr('r0', f[s])
        g('bl m0c_fe_canon')
    g(f'ldr r0, [sp, #{f["X"]}]', 'lsls r0, r0, #31', f'ldr r1, [sp, #{f["Y"] + 28}]', 'orrs r1, r0',
      f'str r1, [sp, #{f["Y"] + 28}]', 'ldr r2, [sp, #0]')
    g.sp_addr('r3', f['Y'])
    store_bytes32(g, 'r2', 'r3')
    epilogue(g, f.size)
    g.endfunc(name)


def emit_decompress(g):
    """m0c_ge_decompress(r0 = out extended point, r1 = 32 bytes) -> r0 = 0 ok, 1 fail.

    RFC 8032 section 5.1.3: one (p-5)/8 power; x = 0 with the sign bit set fails.
    """
    name = 'm0c_ge_decompress'
    f = Frame()
    for s, n in (('OUT', 4), ('SIGN', 4), ('Y', 32), ('YY', 32), ('U', 32), ('V', 32), ('X2', 32),
                 ('X', 32), ('T', 32), ('TMP', 32), ('V3', 32)):
        f.alloc(s, n)
    g.func(name)
    fail, done = 'm0c_dc_fail', 'm0c_dc_done'
    prologue(g, f.size)
    g.label('m0c_dc_body')
    g('str r0, [sp, #0]')
    g.label('m0c_dc_load')
    g('mov r2, r1')
    load_bytes32(g, f['Y'], 'r2')
    g(f'ldr r4, [sp, #{f["Y"] + 28}]', 'lsrs r5, r4, #31', f'str r5, [sp, #{f["SIGN"]}]',
      'lsls r4, r4, #1', 'lsrs r4, r4, #1', f'str r4, [sp, #{f["Y"] + 28}]')
    g.label('m0c_dc_y_test')
    # y >= p  <=>  y + 19 >= 2^255
    g.sp_addr('r0', f['Y'])
    g('ldr r1, [r0, #0]', 'adds r1, #19', 'movs r3, #0')
    for i in range(1, 8):
        g(f'ldr r1, [r0, #{4 * i}]', 'adcs r1, r3')
    g('lsrs r1, r1, #31')
    jump_if(g, 'bne', fail)
    g.label('m0c_dc_first_candidate')
    fop(g, 'sqr', S(f['YY']), S(f['Y']))
    fop(g, 'sub', S(f['U']), S(f['YY']), C('m0c_ed_one'))
    fop(g, 'mul', S(f['V']), S(f['YY']), C('m0c_ed_d'))
    fop(g, 'add', S(f['V']), S(f['V']), C('m0c_ed_one'))
    fop(g, 'sqr', S(f['V3']), S(f['V']))
    fop(g, 'mul', S(f['V3']), S(f['V3']), S(f['V']))        # v^3
    fop(g, 'sqr', S(f['T']), S(f['V3']))
    fop(g, 'mul', S(f['T']), S(f['T']), S(f['V']))          # v^7
    fop(g, 'mul', S(f['T']), S(f['T']), S(f['U']))          # u v^7
    g.sp_addr('r0', f['T'])
    g.sp_addr('r1', f['T'])
    g('bl m0c_fe_pow')
    fop(g, 'mul', S(f['X']), S(f['T']), S(f['V3']))
    fop(g, 'mul', S(f['X']), S(f['X']), S(f['U']))          # u v^3 (u v^7)^((p-5)/8)
    fop(g, 'sqr', S(f['T']), S(f['X']))
    fop(g, 'mul', S(f['T']), S(f['T']), S(f['V']))          # v x^2
    g.label('m0c_dc_first_eq')
    fop(g, 'eq', S(f['TMP']), S(f['T']), S(f['U']))
    ok1 = 'm0c_dc_canon_x'
    g.label('m0c_dc_first_status')
    g('cmp r0, #0')
    jump_if(g, 'beq', ok1)
    g.label('m0c_dc_second_candidate')
    fop(g, 'sub', S(f['X2']), C('m0c_ed_zero'), S(f['U']))
    g.label('m0c_dc_second_eq')
    fop(g, 'eq', S(f['TMP']), S(f['T']), S(f['X2']))
    g.label('m0c_dc_second_status')
    g('cmp r0, #0')
    jump_if(g, 'bne', fail)
    g.label('m0c_dc_sqrt_fix')
    fop(g, 'mul', S(f['X']), S(f['X']), C('m0c_ed_sqrtm1'))
    g.label(ok1)
    g.sp_addr('r0', f['X'])
    g('bl m0c_fe_canon')
    g.label('m0c_dc_zero_test')
    # x == 0 and sign: fail
    g.sp_addr('r0', f['X'])
    g('ldm r0!, {r1-r4}', 'orrs r1, r2', 'orrs r1, r3', 'orrs r1, r4', 'ldm r0!, {r2-r5}',
      'orrs r1, r2', 'orrs r1, r3', 'orrs r1, r4', 'orrs r1, r5', f'ldr r2, [sp, #{f["SIGN"]}]',
      'cmp r1, #0')
    okz = 'm0c_dc_parity'
    jump_if(g, 'bne', okz)
    g.label('m0c_dc_sign_test')
    g('cmp r2, #0')
    jump_if(g, 'bne', fail)
    g.label(okz)
    # if (x & 1) != sign: x = p - x
    same = 'm0c_dc_output'
    g(f'ldr r0, [sp, #{f["X"]}]', 'movs r1, #1', 'ands r0, r1', f'ldr r1, [sp, #{f["SIGN"]}]',
      'cmp r0, r1', f'beq {same}')
    g.label('m0c_dc_negate_x')
    fop(g, 'sub', S(f['X']), C('m0c_ed_zero'), S(f['X']))
    g.sp_addr('r0', f['X'])
    g('bl m0c_fe_canon')
    g.label(same)
    call_copy(g, P(f['OUT'], 0), S(f['X']), 8)
    call_copy(g, P(f['OUT'], 32), S(f['Y']), 8)
    call_copy(g, P(f['OUT'], 64), C('m0c_ed_one'), 8)
    fop(g, 'mul', P(f['OUT'], 96), S(f['X']), S(f['Y']))
    g.label('m0c_dc_success')
    g('movs r0, #0', f'b {done}')
    g.label(fail)
    g('movs r0, #1')
    g.label(done)
    epilogue(g, f.size)
    g.endfunc(name)


def pt(off):
    return [S(off + 32 * i) for i in range(4)]


def ptp(ptr_off):
    return [P(ptr_off, 32 * i) for i in range(4)]


# ---------------------------------------------------------------------------
# Point arithmetic: dedicated doubling, mixed and cached addition
# ---------------------------------------------------------------------------
# Point forms (frame operands, 32 bytes per coordinate):
#   p3 (X, Y, Z, T) extended; p1p1 (X, Y, Z, T) with x = X/Z, y = Y/T; p2 = p3 without T.
#   niels (y+x, y-x, 2dxy) affine; cached (Y+X, Y-X, Z, 2dT).

def ge_p1p1_to_p3(g, t, r, with_t=True):
    fop(g, 'mul', r[0], t[0], t[3])
    fop(g, 'mul', r[1], t[1], t[2])
    fop(g, 'mul', r[2], t[2], t[3])
    if with_t:
        fop(g, 'mul', r[3], t[0], t[1])


def ge_dbl(g, f, r, t):
    """t (p1p1) = 2 r, r read as p2."""
    fop(g, 'sqr', S(f['A']), r[0])
    fop(g, 'sqr', S(f['B']), r[1])
    fop(g, 'sqr', S(f['C']), r[2])
    fop(g, 'add', S(f['C']), S(f['C']), S(f['C']))
    fop(g, 'add', S(f['D']), r[0], r[1])
    fop(g, 'sqr', S(f['D']), S(f['D']))
    fop(g, 'add', t[1], S(f['B']), S(f['A']))
    fop(g, 'sub', t[2], S(f['B']), S(f['A']))
    fop(g, 'sub', t[0], S(f['D']), t[1])
    fop(g, 'sub', t[3], S(f['C']), t[2])


def ge_add(g, f, r, e, t, cached, neg=False):
    """t (p1p1) = r (p3) +/- e; e is niels (3 coordinates) or cached (4)."""
    ypx, ymx = (e[1], e[0]) if neg else (e[0], e[1])
    fop(g, 'add', S(f['A']), r[1], r[0])
    fop(g, 'sub', S(f['B']), r[1], r[0])
    fop(g, 'mul', S(f['A']), S(f['A']), ypx)
    fop(g, 'mul', S(f['B']), S(f['B']), ymx)
    fop(g, 'mul', S(f['C']), r[3], e[3] if cached else e[2])
    if cached:
        fop(g, 'mul', S(f['D']), r[2], e[2])
        fop(g, 'add', S(f['D']), S(f['D']), S(f['D']))
    else:
        fop(g, 'add', S(f['D']), r[2], r[2])
    fop(g, 'sub', t[0], S(f['A']), S(f['B']))
    fop(g, 'add', t[1], S(f['A']), S(f['B']))
    zc, tc = ('sub', 'add') if neg else ('add', 'sub')
    fop(g, zc, t[2], S(f['D']), S(f['C']))
    fop(g, tc, t[3], S(f['D']), S(f['C']))


def signed_add(g, f, r, t, digit_slot, cached, site):
    """t (p1p1) = r +/- entry at frame pointer EP, the sign of the digit at digit_slot.

    One copy of the addition: a negative digit swaps the pointers to y+x and y-x and the
    destinations of D + C and D - C, which negates the entry. Verify only (public digits).
    """
    g(f'ldr r0, [sp, #{f[digit_slot]}]', 'lsrs r0, r0, #31', 'lsls r0, r0, #5',
      f'ldr r1, [sp, #{f["EP"]}]', 'adds r2, r1, r0', f'str r2, [sp, #{f["EA"]}]', 'adds r1, #32',
      'subs r1, r0', f'str r1, [sp, #{f["EB"]}]')
    g.sp_addr('r1', f['T'] + 64)
    g('adds r2, r1, r0', f'str r2, [sp, #{f["TZ"]}]', 'adds r1, #32', 'subs r1, r0',
      f'str r1, [sp, #{f["TT"]}]')
    e = [P(f['EA']), P(f['EB']), P(f['EP'], 64), P(f['EP'], 96)]
    g.label(f'{site}_add')
    ge_add(g, f, r, e, [t[0], t[1], P(f['TZ']), P(f['TT'])], cached=cached)


def emit_lookup(g):
    """m0c_ge_lookup(r0 = out niels (24 words) + 8 scratch words, r1 = row, r2 = digit).

    Constant time in the digit, |digit| <= 8: out = OR over k of (entry k & mask k), four
    words at a time in registers, plus (1, 1, 0) for digit 0; then a masked swap of
    y+x / y-x and a masked negation of 2dxy for a negative digit.
    """
    name = 'm0c_ge_lookup'
    f = Frame()
    for s_, n in (('OUT', 4), ('ROW', 4), ('NEG', 4), ('BLK', 4), ('Z', 4), ('PAD', 4), ('M', 32)):
        f.alloc(s_, n)
    o = f.slots
    g.func(name)
    prologue(g, f.size)
    g(f'str r0, [sp, #{o["OUT"]}]', f'str r1, [sp, #{o["ROW"]}]', 'lsrs r3, r2, #31', 'rsbs r3, r3, #0',
      'eors r2, r3', 'subs r2, r3', f'str r3, [sp, #{o["NEG"]}]', 'subs r4, r2, #1', 'lsrs r4, r4, #31',
      f'str r4, [sp, #{o["Z"]}]')
    for k in range(1, 9):
        g(f'movs r4, #{k}', 'eors r4, r2', 'subs r4, #1', 'lsrs r4, r4, #31', 'rsbs r4, r4, #0',
          f'str r4, [sp, #{o["M"] + 4 * (k - 1)}]')
    blk = g.local('lkb')
    g('movs r0, #0', f'str r0, [sp, #{o["BLK"]}]')
    g.label(blk)
    g(f'ldr r2, [sp, #{o["ROW"]}]', f'ldr r0, [sp, #{o["BLK"]}]', 'lsls r0, r0, #4', 'adds r2, r0',
      'movs r4, #0', 'movs r5, #0', 'movs r6, #0', 'movs r7, #0')
    for k in range(8):
        g(f'ldr r3, [sp, #{o["M"] + 4 * k}]',
          'ldm r2!, {r0, r1}', 'ands r0, r3', 'ands r1, r3', 'orrs r4, r0', 'orrs r5, r1',
          'ldm r2!, {r0, r1}', 'ands r0, r3', 'ands r1, r3', 'orrs r6, r0', 'orrs r7, r1')
        if k < 7:
            g('adds r2, #80')
    g(f'ldr r0, [sp, #{o["OUT"]}]', f'ldr r1, [sp, #{o["BLK"]}]', 'lsls r1, r1, #4', 'adds r0, r1',
      'stm r0!, {r4-r7}', f'ldr r0, [sp, #{o["BLK"]}]', 'adds r0, #1', f'str r0, [sp, #{o["BLK"]}]',
      'cmp r0, #6')
    jump_if(g, 'bne', blk)
    # digit 0 selects the identity (1, 1, 0)
    g(f'ldr r0, [sp, #{o["OUT"]}]', f'ldr r1, [sp, #{o["Z"]}]', 'ldr r2, [r0, #0]', 'orrs r2, r1',
      'str r2, [r0, #0]', 'ldr r2, [r0, #32]', 'orrs r2, r1', 'str r2, [r0, #32]')
    # negative digit: swap y+x and y-x, negate 2dxy
    sw = g.local('lks')
    g(f'ldr r3, [sp, #{o["NEG"]}]', 'movs r7, #8')
    g.label(sw)
    g('ldr r4, [r0, #0]', 'ldr r5, [r0, #32]', 'movs r6, r4', 'eors r6, r5', 'ands r6, r3', 'eors r4, r6',
      'eors r5, r6', 'str r4, [r0, #0]', 'str r5, [r0, #32]', 'adds r0, #4', 'subs r7, #1', f'bne {sw}')
    fop(g, 'sub', P(o['OUT'], 96), C('m0c_ed_zero'), P(o['OUT'], 64))
    g(f'ldr r0, [sp, #{o["OUT"]}]', 'adds r0, #64', 'adds r1, r0, #0', 'adds r1, #32', 'movs r2, #8',
      f'ldr r3, [sp, #{o["NEG"]}]', 'bl m0c_cmov')
    epilogue(g, f.size)
    g.endfunc(name)


# ---------------------------------------------------------------------------
# Scalar multiplication: signed comb (Hamburg 2012), windowed NAF double-scalar
# ---------------------------------------------------------------------------

VARIANTS = {'compact': 2, 'fast': 16}        # variant -> number of combs (four teeth each)
WINDOW_A = 3                           # wNAF width over h (odd multiples of -A on the stack)
WINDOW_B = 5                           # wNAF width over s (odd multiples 1..15 of B in flash)


def emit_recode_comb(g, ncombs):
    """m0c_sc_recode_comb(r0 = digits[64] bytes, r1 = scalar bytes[32], value < 2^255).

    u = (e >> 1) | 2^255, so (e | 1) = sum (2 u_j - 1) 2^j. Digit q = i n + (n - 1 - c) is the
    signed comb index of teeth u_{i + d(4c + k)}, k < 4, d = 64 / n, stored plus 8: +(idx + 1)
    when the top tooth is 1, else -(idx + 1) with the lower teeth complemented. Constant time.
    """
    name = 'm0c_sc_recode_comb'
    n = ncombs
    dd = 64 // n
    lg = n.bit_length() - 1
    f = Frame()
    for s_, sz in (('U', 32), ('E', 4), ('Q', 4)):
        f.alloc(s_, sz)
    g.func(name)
    prologue(g, f.size)
    g(f'str r0, [sp, #{f["E"]}]')
    g.sp_addr('r3', f['U'])
    l1, l2 = g.local('rcu'), g.local('rcq')
    g('movs r2, #31')
    g.label(l1)
    g('ldrb r4, [r1]', 'ldrb r5, [r1, #1]', 'lsrs r4, r4, #1', 'lsls r5, r5, #7', 'orrs r4, r5',
      'strb r4, [r3]', 'adds r1, #1', 'adds r3, #1', 'subs r2, #1', f'bne {l1}',
      'ldrb r4, [r1]', 'lsrs r4, r4, #1', 'movs r5, #128', 'orrs r4, r5', 'strb r4, [r3]',
      'movs r2, #0', f'str r2, [sp, #{f["Q"]}]')
    g.label(l2)
    g(f'ldr r2, [sp, #{f["Q"]}]')
    g(f'lsrs r3, r2, #{lg}' if lg else 'movs r3, r2')
    if n > 1:
        g(f'movs r4, #{n - 1}', 'ands r4, r2', f'movs r5, #{n - 1}', 'subs r5, r4',
          f'lsls r5, r5, #{(4 * dd).bit_length() - 1}', 'adds r3, r5')
    g.sp_addr('r7', f['U'])
    g('movs r6, #0')
    for k in range(4):
        g('adds r4, r3, #0')
        if k:
            g(f'adds r4, #{k * dd}')
        g('lsrs r5, r4, #3', 'movs r0, #31', 'ands r5, r0', 'ldrb r5, [r7, r5]', 'movs r0, #7', 'ands r4, r0',
          'lsrs r5, r4',
          'movs r0, #1', 'ands r5, r0')
        if k:
            g(f'lsls r5, r5, #{k}')
        g('orrs r6, r5')
    g('lsrs r4, r6, #3', 'subs r4, #1', 'eors r6, r4', 'movs r0, #7', 'ands r6, r0', 'adds r6, #1',
      'eors r6, r4', 'subs r6, r4', 'adds r6, #8', f'ldr r0, [sp, #{f["E"]}]', 'movs r1, #63', 'ands r2, r1',
      'strb r6, [r0, r2]',
      'adds r2, #1', f'str r2, [sp, #{f["Q"]}]', 'cmp r2, #64')
    jump_if(g, 'bne', l2)
    epilogue(g, f.size)
    g.endfunc(name)


def emit_mul_base(g, ncombs):
    """m0c_ge_mul_base(r0 = out p3, r1 = scalar bytes[32], < 2^255). Constant time.

    [e | 1]B by the signed comb: d = 64 / n rounds, each one doubling (none before the first)
    and n lookups and additions. Then B is subtracted when e is even, by selecting B or the
    identity in constant time.
    """
    name = 'm0c_ge_mul_base'
    f = Frame()
    for s_, sz in (('OUT', 4), ('SC', 4), ('Q', 4), ('CC', 4), ('ROW', 4), ('PAD', 4), ('E', 64), ('H', 128),
                   ('T', 128), ('N', 128), ('A', 32), ('B', 32), ('C', 32), ('D', 32)):
        f.alloc(s_, sz)
    g.func(name)
    prologue(g, f.size)
    g('str r0, [sp, #0]', f'str r1, [sp, #{f["SC"]}]')
    g.sp_addr('r0', f['E'])
    g('bl m0c_sc_recode_comb')
    set_identity(g, f['H'])
    H, T, N = pt(f['H']), pt(f['T']), [S(f['N'] + 32 * i) for i in range(3)]
    outer, inner, done = g.local('hcg'), g.local('hc'), g.local('hcd')
    g('movs r0, #63', f'str r0, [sp, #{f["Q"]}]')
    g.label(outer)
    g.code_addr('r0', 'm0c_ed_comb')
    g(f'str r0, [sp, #{f["ROW"]}]', f'movs r0, #{ncombs}', f'str r0, [sp, #{f["CC"]}]')
    g.label(inner)
    g.sp_addr('r0', f['N'])
    g(f'ldr r1, [sp, #{f["ROW"]}]', f'ldr r2, [sp, #{f["Q"]}]')
    g.sp_addr('r3', f['E'])
    g('movs r4, #63', 'ands r2, r4', 'ldrb r2, [r3, r2]', 'subs r2, #8', 'bl m0c_ge_lookup')
    ge_add(g, f, H, N, T, cached=False)
    # a doubling follows the last addition of every round but the final one; it needs no T
    with_t, conv = g.local('hct'), g.local('hcv')
    g(f'ldr r0, [sp, #{f["CC"]}]', 'cmp r0, #1')
    jump_if(g, 'bne', with_t)
    g(f'ldr r0, [sp, #{f["Q"]}]', 'cmp r0, #0')
    jump_if(g, 'beq', with_t)
    ge_p1p1_to_p3(g, T, H, with_t=False)
    g(f'b {conv}')
    g.label(with_t)
    ge_p1p1_to_p3(g, T, H)
    g.label(conv)
    g(f'ldr r0, [sp, #{f["ROW"]}]', 'movs r1, #3', 'lsls r1, r1, #8', 'adds r0, r1',
      f'str r0, [sp, #{f["ROW"]}]', f'ldr r0, [sp, #{f["Q"]}]', 'subs r0, #1',
      f'str r0, [sp, #{f["Q"]}]', f'ldr r0, [sp, #{f["CC"]}]', 'subs r0, #1',
      f'str r0, [sp, #{f["CC"]}]')
    jump_if(g, 'bne', inner)
    g(f'ldr r0, [sp, #{f["Q"]}]', 'cmp r0, #0')
    jump_if(g, 'blt', done)
    ge_dbl(g, f, H, T)
    ge_p1p1_to_p3(g, T, H)
    g(f'b {outer}')
    g.label(done)
    # N = B if e is even, else the identity (1, 1, 0); H = H - N
    call_zero(g, S(f['N']), 24)
    g.sp_addr('r0', f['N'])
    g('movs r1, #1', 'str r1, [r0, #0]', 'str r1, [r0, #32]', f'ldr r1, [sp, #{f["SC"]}]',
      'ldrb r3, [r1]', 'movs r2, #1', 'ands r3, r2', 'subs r3, #1')
    g.sp_addr('r0', f['N'])
    g.code_addr('r1', 'm0c_ed_odd_b')
    g('movs r2, #24', 'bl m0c_cmov')
    ge_add(g, f, H, N, T, cached=False, neg=True)
    ge_p1p1_to_p3(g, T, H)
    call_copy(g, P(f['OUT']), S(f['H']), 32)
    epilogue(g, f.size)
    g.endfunc(name)


def emit_wnaf(g):
    """Right-to-left windowed NAF of a public scalar, variable time (verify only).

    m0c_sbit(r0 = scalar bytes, r1 = i < 256) -> r0 = bit i.
    m0c_sc_wnaf(r0 = digits[256] signed bytes, r1 = scalar bytes[32], r2 = width w, 2 <= w <= 8):
    digits d_i, zero or odd with |d_i| < 2^(w-1), and sum d_i 2^i = scalar when scalar < 2^255.
    Loop invariant: sum_{j < bit} d_j 2^j + carry 2^bit = scalar mod 2^bit.
    """
    g.func('m0c_sbit')
    g('push {lr}', 'lsrs r2, r1, #3', 'ldrb r2, [r0, r2]', 'movs r3, #7', 'ands r1, r3', 'lsrs r2, r1',
      'movs r0, #1', 'ands r0, r2', 'pop {pc}')
    g.endfunc('m0c_sbit')

    f = Frame()
    for s_ in ('OUT', 'SCL', 'W', 'BIT', 'CARRY', 'NOW', 'WORD', 'J'):
        f.alloc(s_, 4)
    o = f.slots
    g.func('m0c_sc_wnaf')
    prologue(g, f.size)
    loop, end, odd, nok, wl, we = (g.local(x) for x in ('wn', 'wne', 'wno', 'wnk', 'wnw', 'wnx'))
    g(f'str r0, [sp, #{o["OUT"]}]', f'str r1, [sp, #{o["SCL"]}]', f'str r2, [sp, #{o["W"]}]')
    call_zero(g, P(o['OUT']), 64)
    g('movs r0, #0', f'str r0, [sp, #{o["BIT"]}]', f'str r0, [sp, #{o["CARRY"]}]')
    g.label(loop)
    g(f'ldr r1, [sp, #{o["BIT"]}]', 'cmp r1, #255')
    jump_if(g, 'bhi', end)
    g(f'ldr r0, [sp, #{o["SCL"]}]', 'bl m0c_sbit', f'ldr r1, [sp, #{o["CARRY"]}]', 'cmp r0, r1')
    jump_if(g, 'bne', odd)
    # bit + carry is even: digit 0, carry unchanged
    g(f'ldr r0, [sp, #{o["BIT"]}]', 'adds r0, #1', f'str r0, [sp, #{o["BIT"]}]', f'b {loop}')
    g.label(odd)
    # now = min(w, 256 - bit); word = bits [bit, bit + now) + carry
    g(f'ldr r0, [sp, #{o["W"]}]', f'ldr r1, [sp, #{o["BIT"]}]', 'movs r2, #1', 'lsls r2, r2, #8',
      'subs r1, r2, r1', 'cmp r0, r1')
    jump_if(g, 'ble', nok)
    g('mov r0, r1')
    g.label(nok)
    g(f'str r0, [sp, #{o["NOW"]}]', f'ldr r0, [sp, #{o["CARRY"]}]', f'str r0, [sp, #{o["WORD"]}]',
      'movs r0, #0', f'str r0, [sp, #{o["J"]}]')
    g.label(wl)
    g(f'ldr r0, [sp, #{o["J"]}]', f'ldr r1, [sp, #{o["NOW"]}]', 'cmp r0, r1')
    jump_if(g, 'bge', we)
    g(f'ldr r1, [sp, #{o["BIT"]}]', 'adds r1, r0', f'ldr r0, [sp, #{o["SCL"]}]', 'bl m0c_sbit',
      f'ldr r1, [sp, #{o["J"]}]', 'lsls r0, r1', f'ldr r1, [sp, #{o["WORD"]}]', 'adds r1, r0',
      f'str r1, [sp, #{o["WORD"]}]', f'ldr r0, [sp, #{o["J"]}]', 'adds r0, #1', f'str r0, [sp, #{o["J"]}]',
      f'b {wl}')
    g.label(we)
    # carry = bit w - 1 of word; digit = word - carry 2^w; bit += now
    g(f'ldr r0, [sp, #{o["WORD"]}]', f'ldr r2, [sp, #{o["W"]}]', 'subs r2, #1', 'movs r1, r0', 'lsrs r1, r2',
      'movs r3, #1', 'ands r1, r3', f'str r1, [sp, #{o["CARRY"]}]', 'adds r2, #1', 'lsls r1, r2', 'subs r0, r1',
      f'ldr r1, [sp, #{o["OUT"]}]', f'ldr r2, [sp, #{o["BIT"]}]', 'strb r0, [r1, r2]',
      f'ldr r1, [sp, #{o["NOW"]}]', 'adds r2, r1', f'str r2, [sp, #{o["BIT"]}]', f'b {loop}')
    g.label(end)
    epilogue(g, f.size)
    g.endfunc('m0c_sc_wnaf')


def emit_dsm(g):
    """m0c_ge_dsm(r0 = out (X, Y, Z), r1 = s digits[256], r2 = h digits[256], r3 = A (p3)).

    out = s B - h A, variable time (public inputs), from the windowed NAF digits of s (width
    WINDOW_B, odd multiples 1..15 of B from flash) and h (width WINDOW_A, odd multiples of -A,
    2^(wa-2) cached entries on the stack). One doubling per position from the highest nonzero
    digit down. out must not overlap the inputs.
    """
    name = 'm0c_ge_dsm'
    wa = WINDOW_A
    m = 1 << (wa - 2)
    f = Frame()
    for s_, sz in (('OUT', 4), ('I', 4), ('DA', 4), ('DB', 4), ('EP', 4), ('SP', 4), ('HP', 4),
                   ('AP', 4), ('EA', 4), ('EB', 4), ('TZ', 4), ('TT', 4),
                   ('R', 128), ('T', 128), ('A', 32), ('B', 32), ('C', 32), ('D', 32), ('AI', 128 * m)):
        f.alloc(s_, sz)
    g.func(name)
    prologue(g, f.size)
    g.label('m0c_dsm_body')
    g('str r0, [sp, #0]', f'str r1, [sp, #{f["SP"]}]', f'str r2, [sp, #{f["HP"]}]',
      f'str r3, [sp, #{f["AP"]}]')
    R, T = pt(f['R']), pt(f['T'])

    def ai(k):
        return [S(f['AI'] + 128 * k + 32 * i) for i in range(4)]

    def neg_a():
        fop(g, 'sub', R[0], C('m0c_ed_zero'), P(f['AP'], 0))
        call_copy(g, R[1], P(f['AP'], 32), 16)
        fop(g, 'sub', R[3], C('m0c_ed_zero'), P(f['AP'], 96))

    def to_cached(src, k):
        c = ai(k)
        fop(g, 'add', c[0], src[1], src[0])
        fop(g, 'sub', c[1], src[1], src[0])
        call_copy(g, c[2], src[2], 8)
        fop(g, 'mul', c[3], src[3], C('m0c_ed_d2'))

    # AI[k] = cached((2k+1)(-A)); AI[m-1] holds cached(2(-A)) until the last step overwrites it
    neg_a()
    to_cached(R, 0)
    ge_dbl(g, f, R, T)
    ge_p1p1_to_p3(g, T, R)
    to_cached(R, m - 1)
    neg_a()
    for k in range(1, m):
        ge_add(g, f, R, ai(m - 1), T, cached=True)
        ge_p1p1_to_p3(g, T, R)
        to_cached(R, k)
    # I = highest position with a nonzero digit (-1 if none)
    top, tope = 'm0c_dsm_scan', 'm0c_dsm_save_top'
    g.label('m0c_dsm_start_scan')
    g('movs r0, #255')
    g.label(top)
    g(f'ldr r1, [sp, #{f["HP"]}]', 'ldrb r1, [r1, r0]', f'ldr r2, [sp, #{f["SP"]}]', 'ldrb r2, [r2, r0]',
      'orrs r1, r2')
    g.label('m0c_dsm_scan_branch')
    jump_if(g, 'bne', tope)
    g.label('m0c_dsm_scan_dec')
    g('subs r0, #1')
    g.label('m0c_dsm_scan_back')
    jump_if(g, 'bpl', top)
    g.label(tope)
    g(f'str r0, [sp, #{f["I"]}]')
    g.label('m0c_dsm_identity')
    set_identity(g, f['R'])
    loop, end = 'm0c_dsm_loop', 'm0c_dsm_output'
    g.label(loop)
    g(f'ldr r0, [sp, #{f["I"]}]', 'cmp r0, #0')
    g.label('m0c_dsm_loop_branch')
    jump_if(g, 'blt', end)
    g.label('m0c_dsm_load_digits')
    for slot, ptr in (('DA', 'HP'), ('DB', 'SP')):
        g(f'ldr r1, [sp, #{f[ptr]}]', 'ldrb r1, [r1, r0]', 'lsls r1, r1, #24', 'asrs r1, r1, #24',
          f'str r1, [sp, #{f[slot]}]')
    g.label('m0c_dsm_double')
    ge_dbl(g, f, R, T)
    p2, noa = 'm0c_dsm_dbl_p2', 'm0c_dsm_test_a'
    g.label('m0c_dsm_test_digits')
    g(f'ldr r0, [sp, #{f["DA"]}]', f'ldr r1, [sp, #{f["DB"]}]', 'orrs r0, r1')
    g.label('m0c_dsm_digits_branch')
    jump_if(g, 'beq', p2)
    g.label('m0c_dsm_dbl_p3')
    ge_p1p1_to_p3(g, T, R)
    g.label('m0c_dsm_dbl_jump')
    g(f'b {noa}')
    g.label(p2)
    ge_p1p1_to_p3(g, T, R, with_t=False)
    g.label(noa)

    def add_digit(slot, base, cached, stride_code, next_t):
        site = f'm0c_dsm_{slot[-1].lower()}'
        skip = f'{site}_done'
        g(f'ldr r0, [sp, #{f[slot]}]', 'cmp r0, #0')
        g.label(f'{site}_branch')
        jump_if(g, 'beq', skip)
        g.label(f'{site}_index')
        g(f'ldr r0, [sp, #{f[slot]}]', 'lsrs r1, r0, #31', 'rsbs r1, r1, #0', 'eors r0, r1', 'subs r0, r1',
          'lsrs r0, r0, #1', *stride_code)
        g.label(f'{site}_table')
        base('r1')
        g.label(f'{site}_entry')
        g('adds r0, r1', f'str r0, [sp, #{f["EP"]}]')
        signed_add(g, f, R, T, slot, cached, site)
        if next_t is None:
            g.label(f'{site}_p2')
            ge_p1p1_to_p3(g, T, R, with_t=False)
        else:
            p2x, done = f'{site}_p2', f'{site}_join'
            g.label(f'{site}_test_next')
            g(f'ldr r0, [sp, #{f[next_t]}]', 'cmp r0, #0')
            g.label(f'{site}_next_branch')
            jump_if(g, 'beq', p2x)
            g.label(f'{site}_p3')
            ge_p1p1_to_p3(g, T, R)
            g.label(f'{site}_jump_join')
            g(f'b {done}')
            g.label(p2x)
            ge_p1p1_to_p3(g, T, R, with_t=False)
            g.label(done)
        g.label(skip)

    add_digit('DA', lambda reg: g.sp_addr(reg, f['AI']), True, ['lsls r0, r0, #7'], 'DB')
    add_digit('DB', lambda reg: g.code_addr(reg, 'm0c_ed_odd_b'), False, ['movs r1, #96', 'muls r0, r1'],
              None)
    g.label('m0c_dsm_dec_index')
    g(f'ldr r0, [sp, #{f["I"]}]', 'subs r0, #1', f'str r0, [sp, #{f["I"]}]')
    g.label('m0c_dsm_jump_loop')
    g(f'b {loop}')
    g.label(end)
    call_copy(g, P(f['OUT']), S(f['R']), 24)
    g.label('m0c_dsm_leave')
    epilogue(g, f.size)
    g.endfunc(name)


# ---------------------------------------------------------------------------
# C ABI entries
# ---------------------------------------------------------------------------
CTX = SHA.CTX_SIZE


def abi_enter(g, size):
    g('push {r4-r7, lr}', 'mov r4, r8', 'mov r5, r9', 'mov r6, r10', 'mov r7, r11', 'push {r4-r7}')
    rest = size
    while rest:
        step = min(rest, 508)
        g(f'sub sp, #{step}')
        rest -= step


def abi_leave(g, size, wipe=None):
    """Optionally zero the frame and the deepest callee stack (wipe = callee bytes). With a wipe
    (pubkey and sign, which return void) r0 and lr are zero at return as well."""
    if wipe:
        total = size + wipe
        assert total % 8 == 0
        rest = wipe
        while rest:
            step = min(rest, 508)
            g(f'sub sp, #{step}  @ wipe')
            rest -= step
        lp = g.local('wipe')
        assert total // 8 < 256
        g('movs r1, #0', 'mov lr, r1', 'movs r2, #0', 'add r0, sp, #0', f'movs r3, #{total // 8}')
        g.label(lp)
        g('stm r0!, {r1, r2}', 'subs r3, #1', f'bne {lp}', 'movs r0, #0')
        rest = wipe
        while rest:
            step = min(rest, 508)
            g(f'add sp, #{step}  @ wipe')
            rest -= step
    rest = size
    while rest:
        step = min(rest, 508)
        g(f'add sp, #{step}')
        rest -= step
    g('movs r1, #0', 'mov r12, r1', 'pop {r4-r7}', 'mov r8, r4', 'mov r9, r5', 'mov r10, r6',
      'mov r11, r7', 'pop {r4-r7, pc}')


def hash_parts(g, f, out_off, parts):
    """SHA-512 over parts [(addr loader, len loader)] into frame out_off."""
    g.sp_addr('r0', f['CTX'])
    g('bl m0c_sha512_init')
    for addr, ln in parts:
        addr(g, 'r1')
        ln(g, 'r2')
        g.sp_addr('r0', f['CTX'])
        g('bl m0c_sha512_update')
    g.sp_addr('r0', f['CTX'])
    g.sp_addr('r1', out_off)
    g('bl m0c_sha512_final')


def const_len(n):
    return lambda g, reg: g(f'movs {reg}, #{n}')


def slot_word(off):
    return lambda g, reg: g(f'ldr {reg}, [sp, #{off}]')


def clamp(g, off):
    g(f'ldr r0, [sp, #{off}]', 'lsrs r0, r0, #3', 'lsls r0, r0, #3', f'str r0, [sp, #{off}]',
      f'ldr r0, [sp, #{off + 28}]', 'lsls r0, r0, #2', 'lsrs r0, r0, #2', 'movs r1, #1',
      'lsls r1, r1, #30', 'orrs r0, r1', f'str r0, [sp, #{off + 28}]')


def mul_base(g, out_off, k_off):
    g.sp_addr('r0', out_off)
    g.sp_addr('r1', k_off)
    g('bl m0c_ge_mul_base')


def emit_pubkey(g, wipe):
    f = Frame()
    for s, n in (('PK', 4), ('SEED', 4), ('HS', 64), ('CTX', CTX)):
        f.alloc(s, n)
    f.slots['PT'] = f['CTX']                     # the point is live only after the hash
    f.size = (f.size + 7) // 8 * 8
    name = 'm0c_ed25519_pubkey'
    g.func(name, glob=True)
    abi_enter(g, f.size)
    g('str r0, [sp, #0]', 'str r1, [sp, #4]')
    hash_parts(g, f, f['HS'], [(slot_word(f['SEED']), const_len(32))])
    clamp(g, f['HS'])
    mul_base(g, f['PT'], f['HS'])
    g('ldr r0, [sp, #0]')
    g.sp_addr('r1', f['PT'])
    g('bl m0c_ge_compress')
    abi_leave(g, f.size, wipe)
    g.endfunc(name)
    return f.size


def emit_sign(g, wipe):
    f = Frame()
    for s, n in (('SIG', 4), ('MSG', 4), ('LEN', 4), ('SK', 4), ('HS', 64), ('RH', 64),
                 ('RR', 32), ('KK', 32), ('SS', 32), ('RS', 32), ('CTX', CTX)):
        f.alloc(s, n)
    # R's point lives between the second and third hashes; RH is dead once r is reduced.
    f.slots.update(PT=f['CTX'], KH=f['RH'])
    f.size = (f.size + 7) // 8 * 8
    name = 'm0c_ed25519_sign'
    g.func(name, glob=True)
    abi_enter(g, f.size)
    g('str r0, [sp, #0]', 'str r1, [sp, #4]', 'str r2, [sp, #8]', 'str r3, [sp, #12]')
    hash_parts(g, f, f['HS'], [(slot_word(f['SK']), const_len(32))])
    clamp(g, f['HS'])
    hash_parts(g, f, f['RH'], [(S(f['HS'] + 32), const_len(32)),
                               (slot_word(f['MSG']), slot_word(f['LEN']))])
    g.sp_addr('r0', f['RR'])
    g.sp_addr('r1', f['RH'])
    g('bl m0c_sc_reduce')
    mul_base(g, f['PT'], f['RR'])
    g.sp_addr('r0', f['RS'])
    g.sp_addr('r1', f['PT'])
    g('bl m0c_ge_compress')
    hash_parts(g, f, f['KH'], [(S(f['RS']), const_len(32)), (P(f['SK'], 32), const_len(32)),
                               (slot_word(f['MSG']), slot_word(f['LEN']))])
    g.sp_addr('r0', f['KK'])
    g.sp_addr('r1', f['KH'])
    g('bl m0c_sc_reduce')
    g.sp_addr('r0', f['SS'])
    g.sp_addr('r1', f['KK'])
    g.sp_addr('r2', f['HS'])
    g.sp_addr('r3', f['RR'])
    g('bl m0c_sc_muladd')
    g('ldr r2, [sp, #0]')
    g.sp_addr('r3', f['RS'])
    store_bytes32(g, 'r2', 'r3')
    g('ldr r2, [sp, #0]', 'adds r2, #32')
    g.sp_addr('r3', f['SS'])
    store_bytes32(g, 'r2', 'r3')
    abi_leave(g, f.size, wipe)
    g.endfunc(name)
    return f.size


def emit_bytes_diff32(g):
    name = 'm0c_bytes_diff32'
    loop = 'm0c_bytes_diff32_loop'
    g.func(name)
    g('movs r2, #32', 'movs r3, #0')
    g.label(loop)
    g('subs r2, #1', 'ldrb r4, [r0, r2]', 'ldrb r5, [r1, r2]', 'eors r4, r5', 'orrs r3, r4',
      'cmp r2, #0', f'bne {loop}', 'mov r0, r3', 'bx lr')
    g.endfunc(name)


def emit_r_encoding_check(g):
    """Return nonzero for noncanonical y or a sign bit set on y = ±1."""
    name = 'm0c_r_encoding_check'
    high = 'm0c_r_check_high'
    high_middle = 'm0c_r_check_high_middle'
    middle = 'm0c_r_check_middle'
    scan = 'm0c_r_check_scan'
    accept = 'm0c_r_check_pass'
    g.func(name)
    # The high endpoint selects y near p, or the signed encoding of y = 1.
    g('ldrb r2, [r0, #31]', 'ldrb r3, [r0, #0]',
      'cmp r2, #255', f'beq {high}', 'cmp r2, #127', f'beq {high}',
      'cmp r2, #128', f'bne {accept}', 'cmp r3, #1', f'bne {accept}',
      'movs r4, #0', f'b {middle}')
    # With all middle bytes set, the low endpoint distinguishes y ≥ p and y = p−1.
    g.label(high)
    g('cmp r3, #237', f'bhs {high_middle}', 'cmp r2, #255', f'bne {accept}',
      'cmp r3, #236', f'bne {accept}')
    g.label(high_middle)
    g('movs r4, #255')
    g.label(middle)
    g('movs r1, #30')
    g.label(scan)
    g('ldrb r5, [r0, r1]', 'cmp r5, r4', f'bne {accept}',
      'subs r1, #1', f'bne {scan}', 'movs r0, #1', 'bx lr')
    g.label(accept)
    g('movs r0, #0', 'bx lr')
    g.endfunc(name)


def emit_verify(g):
    f = Frame()
    # Shared slots by lifetime: s and h (SS, HH) die at recoding and SB receives s B - h A;
    # the hash (HD, CTX) dies at recoding and U receives the s digits. ENC uses the first 32 bytes
    # of the former R point slot, preserving the offsets and the entry stack bound.
    for s, n in (('SIG', 4), ('MSG', 4), ('LEN', 4), ('PK', 4), ('SB', 96), ('PA', 128), ('ENC', 128),
                 ('DH', 256), ('U', 64 + CTX)):
        f.alloc(s, n)
    assert 64 + CTX >= 256
    f.slots.update(SS=f['SB'], HH=f['SB'] + 32, HD=f['U'], CTX=f['U'] + 64, DS=f['U'],
                   TMP=f['U'] + 32)
    f.size = (f.size + 7) // 8 * 8
    name = 'm0c_ed25519_verify'
    g.func(name, glob=True)
    fail, done = 'm0c_vf_fail', 'm0c_vf_done'
    abi_enter(g, f.size)
    g.label('m0c_vf_body')
    g('str r0, [sp, #0]', 'str r1, [sp, #4]', 'str r2, [sp, #8]', 'str r3, [sp, #12]')
    g.label('m0c_vf_decode_a')
    g.sp_addr('r0', f['PA'])
    g('ldr r1, [sp, #12]', 'bl m0c_ge_decompress')
    g.label('m0c_vf_a_status')
    g('cmp r0, #0')
    jump_if(g, 'bne', fail)
    g.label('m0c_vf_check_r')
    g('ldr r0, [sp, #0]', 'bl m0c_r_encoding_check')
    g.label('m0c_vf_r_status')
    g('cmp r0, #0')
    jump_if(g, 'bne', fail)
    g.label('m0c_vf_scalar')
    # s < L
    g('ldr r2, [sp, #0]', 'adds r2, #32')
    load_bytes32(g, f['SS'], 'r2')
    g.sp_addr('r1', f['SS'])
    g.label('m0c_vf_l9_load')
    g.code_addr('r2', 'm0c_ed_l9')
    g.sp_addr('r3', f['TMP'])
    g.label('m0c_vf_scalar_sub')
    sub_words(g, 8, 'r1', 'r2', 'r3')
    g.label('m0c_vf_scalar_branch')
    jump_if(g, 'bcs', fail)
    g.label('m0c_vf_hash')
    hash_parts(g, f, f['HD'], [(slot_word(f['SIG']), const_len(32)), (slot_word(f['PK']), const_len(32)),
                               (slot_word(f['MSG']), slot_word(f['LEN']))])
    g.sp_addr('r0', f['HH'])
    g.sp_addr('r1', f['HD'])
    g('bl m0c_sc_reduce')
    for dig, sc, w in (('DS', 'SS', WINDOW_B), ('DH', 'HH', WINDOW_A)):
        g.label(f'm0c_vf_wnaf_{dig[-1].lower()}')
        g.sp_addr('r0', f[dig])
        g.sp_addr('r1', f[sc])
        g(f'movs r2, #{w}', 'bl m0c_sc_wnaf')
    g.label('m0c_vf_dsm')
    g.sp_addr('r0', f['SB'])
    g.sp_addr('r1', f['DS'])
    g.sp_addr('r2', f['DH'])
    g.sp_addr('r3', f['PA'])
    g('bl m0c_ge_dsm')
    g.label('m0c_vf_compress')
    g.sp_addr('r0', f['ENC'])
    g.sp_addr('r1', f['SB'])
    g('bl m0c_ge_compress')
    g.label('m0c_vf_compare')
    g.sp_addr('r0', f['ENC'])
    g('ldr r1, [sp, #0]', 'bl m0c_bytes_diff32')
    g.label('m0c_vf_compare_status')
    g('cmp r0, #0')
    jump_if(g, 'bne', fail)
    g.label('m0c_vf_success')
    g('movs r0, #0', f'b {done}')
    g.label(fail)
    g('movs r0, #0', 'mvns r0, r0')
    g.label(done)
    abi_leave(g, f.size)
    g.raw('\t.p2align 2')
    g.label('m0c_vf_l9_literal')
    g.endfunc(name)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

def words_block(g, label, words):
    g.raw('\t.p2align 2')
    g.raw(f'{label}:')
    for i in range(0, len(words), 8):
        g.raw('\t.word ' + ', '.join(f'0x{w:08x}' for w in words[i:i + 8]))


def emit_data(g, ncombs):
    fe = ref.fe_words
    words_block(g, 'm0c_ed_zero', fe(0))
    words_block(g, 'm0c_ed_one', fe(1))
    words_block(g, 'm0c_ed_d', fe(ref.d))
    words_block(g, 'm0c_ed_d2', fe(ref.d2))
    words_block(g, 'm0c_ed_sqrtm1', fe(ref.sqrt_m1))
    words_block(g, 'm0c_ed_mu', [(ref.MU >> (32 * i)) & 0xffffffff for i in range(9)])
    words_block(g, 'm0c_ed_l9', [(ref.L >> (32 * i)) & 0xffffffff for i in range(9)])
    SHA.emit_data(g)
    words_block(g, 'm0c_ed_odd_b', [w for e in ref.table_odd_b() for c in e for w in fe(c)])
    words_block(g, 'm0c_ed_comb', [w for row in ref.table_comb(ncombs) for e in row for c in e for w in fe(c)])

def emit_unit(variant, wipe=None):
    """Return (assembly text, info). Two passes: the wipe size is the callee stack depth."""
    n = VARIANTS[variant]
    if wipe is None:
        _, info = emit_unit(variant, wipe=8)
        d, fn = info['depth'], info['funcs']
        wipe = max(d[c] for e in ('m0c_ed25519_pubkey', 'm0c_ed25519_sign') for c in fn[e]['calls'])
        wipe = (wipe + 7) // 8 * 8
    g = asm.G()
    g.raw(f'@ Generated by tools/gen_ed25519.py {variant} -- do not edit.')
    g.raw('\t.syntax unified')
    g.raw('\t.cpu cortex-m0plus')
    g.raw('\t.thumb')
    # One section, .text of the release unit src/m0crypto_ed25519_VARIANT.S: every branch,
    # call and table address is resolved by the assembler, so the unit has no relocations.
    g.raw('\t.text')
    emit_field(g)
    emit_pow(g)
    emit_inversion(g)
    SHA.emit_all(g)
    emit_mp_mul(g)
    emit_sc_reduce(g)
    emit_sc_muladd(g)
    emit_compress(g)
    emit_decompress(g)
    emit_recode_comb(g, n)
    emit_lookup(g)
    emit_mul_base(g, n)
    emit_wnaf(g)
    emit_dsm(g)
    emit_pubkey(g, wipe)
    emit_sign(g, wipe)
    emit_verify(g)
    emit_bytes_diff32(g)
    emit_r_encoding_check(g)
    g.raw('\t.p2align 2')
    emit_data(g, n)
    depth, funcs = asm.stack_depths(g.lines)
    return '\n'.join(g.lines) + '\n', {'depth': depth, 'funcs': funcs, 'wipe': wipe}


if __name__ == '__main__':
    variant = sys.argv[1]
    if variant not in VARIANTS:
        sys.exit(f'usage: gen_ed25519.py {{{",".join(VARIANTS)}}} [OUT]')
    text, info = emit_unit(variant)
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE.parent / 'src' / f'ed25519_{variant}.S'
    out.write_text(text)
