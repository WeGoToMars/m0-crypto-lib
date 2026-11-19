"""SHA-512 (FIPS 180-4) for Cortex-M0+, Thumb-1: internal to the Ed25519 unit.

Context (196 bytes, word aligned): N at 0 (bytes hashed so far, < 2^32), H at 4
(eight 64-bit words, each stored low word first), BUF at 68 (128 bytes).

Routines (internal ABI: r0-r12 scratch):
  m0c_sha512_init(r0 = ctx)
  m0c_sha512_update(r0 = ctx, r1 = data (any alignment), r2 = len)
  m0c_sha512_final(r0 = ctx, r1 = out, 64 bytes, word aligned)
  m0c_sha512_block(r0 = H, r1 = block, 128 bytes, word aligned)

The block function runs ten groups of eight unrolled rounds. Variables a..h live in
a 64-byte frame area; the eight rounds of a group rename them statically, so no
round moves a variable. The message schedule is a 16-entry circular buffer,
refreshed for 16 rounds at a time by a counted loop with masked indices.
"""
from math import isqrt

CTX_N, CTX_H, CTX_BUF, CTX_SIZE = 0, 4, 68, 196


def _icbrt(n):
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x ** 3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _primes(n):
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


K = [_icbrt(p << 192) & (2**64 - 1) for p in _primes(80)]
IV = [isqrt(p << 128) & (2**64 - 1) for p in _primes(8)]
assert K[0] == 0x428a2f98d728ae22 and IV[0] == 0x6a09e667f3bcc908


def words64(vals):
    out = []
    for v in vals:
        out += [v & 0xffffffff, v >> 32]
    return out


def emit_data(g):
    g.raw('\t.p2align 2')
    g.raw('m0c_sha512_K:')
    for w in words64(K):
        g.raw(f'\t.word 0x{w:08x}')
    g.raw('m0c_sha512_IV:')
    for w in words64(IV):
        g.raw(f'\t.word 0x{w:08x}')


def sigma(g, rots, shr, xl, xh, dl, dh, t):
    """(dl, dh) = XOR of ROTR^n(x) for n in rots, and SHR^shr(x) if given."""
    terms = []                     # (dest, op, src, amount)
    for n in rots:
        if n < 32:
            terms += [(dl, 'lsrs', xl, n), (dl, 'lsls', xh, 32 - n),
                      (dh, 'lsrs', xh, n), (dh, 'lsls', xl, 32 - n)]
        else:
            m = n - 32
            terms += [(dl, 'lsrs', xh, m), (dl, 'lsls', xl, 32 - m),
                      (dh, 'lsrs', xl, m), (dh, 'lsls', xh, 32 - m)]
    if shr:
        terms += [(dl, 'lsrs', xl, shr), (dl, 'lsls', xh, 32 - shr), (dh, 'lsrs', xh, shr)]
    started = set()
    for d, op, s, a in terms:
        if d not in started:
            g(f'{op} {d}, {s}, #{a}')
            started.add(d)
        else:
            g(f'{op} {t}, {s}, #{a}', f'eors {d}, {t}')


# Block frame
VOFF, WOFF, HP, GRP, KP = 0, 64, 192, 196, 200
BFRAME = 204


def round_body(g, r):
    """Round r (0..7) of a group. r6 = W base for the group, r7 = K pointer."""
    def v(name, hi=False):
        idx = 'abcdefgh'.index(name)
        return VOFF + 8 * ((idx - r) % 8) + (4 if hi else 0)
    g(f'ldr r0, [sp, #{v("e")}]', f'ldr r1, [sp, #{v("e", 1)}]')
    sigma(g, (14, 18, 41), None, 'r0', 'r1', 'r2', 'r3', 'r4')
    g(f'ldr r4, [sp, #{v("f")}]', f'ldr r5, [sp, #{v("g")}]', 'eors r4, r5', 'ands r4, r0',
      'eors r4, r5',
      f'ldr r5, [sp, #{v("f", 1)}]', f'ldr r0, [sp, #{v("g", 1)}]', 'eors r5, r0', 'ands r5, r1',
      'eors r5, r0',
      'adds r2, r4', 'adcs r3, r5',
      f'ldr r4, [sp, #{v("h")}]', f'ldr r5, [sp, #{v("h", 1)}]', 'adds r2, r4', 'adcs r3, r5',
      'ldm r7!, {r4, r5}', 'adds r2, r4', 'adcs r3, r5',
      f'ldr r4, [r6, #{8 * r}]', f'ldr r5, [r6, #{8 * r + 4}]', 'adds r2, r4', 'adcs r3, r5',
      # e' = d + T1, into d's slot
      f'ldr r4, [sp, #{v("d")}]', f'ldr r5, [sp, #{v("d", 1)}]', 'adds r4, r2', 'adcs r5, r3',
      f'str r4, [sp, #{v("d")}]', f'str r5, [sp, #{v("d", 1)}]',
      'mov r8, r2', 'mov r9, r3',
      f'ldr r0, [sp, #{v("a")}]', f'ldr r1, [sp, #{v("a", 1)}]')
    sigma(g, (28, 34, 39), None, 'r0', 'r1', 'r2', 'r3', 'r4')
    g(f'ldr r4, [sp, #{v("b")}]', f'ldr r5, [sp, #{v("c")}]', 'eors r5, r4', 'eors r0, r4',
      'ands r0, r5', 'eors r0, r4',
      f'ldr r4, [sp, #{v("b", 1)}]', f'ldr r5, [sp, #{v("c", 1)}]', 'eors r5, r4', 'eors r1, r4',
      'ands r1, r5', 'eors r1, r4',
      'adds r2, r0', 'adcs r3, r1',
      'mov r4, r8', 'mov r5, r9', 'adds r2, r4', 'adcs r3, r5',
      # a' = T1 + T2, into h's slot
      f'str r2, [sp, #{v("h")}]', f'str r3, [sp, #{v("h", 1)}]')


def schedule(g):
    """W[j] += s1(W[j-2]) + W[j-7] + s0(W[j-15]) for j = 0..15 (indices mod 16)."""
    loop = g.local('sched')
    g(f'add r6, sp, #{WOFF}', 'movs r7, #0')
    g.label(loop)
    # s0(W[j+1])
    g('mov r5, r7', 'adds r5, #8', 'movs r4, #0x78', 'ands r5, r4', 'ldr r0, [r6, r5]', 'adds r5, #4',
      'ldr r1, [r6, r5]')
    sigma(g, (1, 8), 7, 'r0', 'r1', 'r2', 'r3', 'r4')
    g('movs r5, #0x78', 'ands r5, r7', 'ldr r0, [r6, r5]', 'adds r5, #4', 'ldr r1, [r6, r5]', 'adds r0, r2',
      'adcs r1, r3',
      # + W[j+9]
      'mov r5, r7', 'adds r5, #72', 'movs r4, #0x78', 'ands r5, r4', 'ldr r2, [r6, r5]', 'adds r5, #4',
      'ldr r3, [r6, r5]', 'adds r0, r2', 'adcs r1, r3',
      'mov r8, r0', 'mov r9, r1',
      # s1(W[j+14])
      'mov r5, r7', 'adds r5, #112', 'movs r4, #0x78', 'ands r5, r4', 'ldr r0, [r6, r5]', 'adds r5, #4',
      'ldr r1, [r6, r5]')
    sigma(g, (19, 61), 6, 'r0', 'r1', 'r2', 'r3', 'r4')
    g('mov r0, r8', 'mov r1, r9', 'adds r0, r2', 'adcs r1, r3',
      'movs r5, #0x78', 'ands r5, r7', 'str r0, [r6, r5]', 'adds r5, #4', 'str r1, [r6, r5]',
      'adds r7, #8', 'cmp r7, #128', f'bne {loop}')


def emit_block(g):
    name = 'm0c_sha512_block'
    g.func(name)
    g('push {lr}', f'sub sp, #{BFRAME}', f'str r0, [sp, #{HP}]')
    # W[0..15] from the big-endian block
    lw = g.local('wload')
    g(f'add r2, sp, #{WOFF}', 'movs r3, #16')
    g.label(lw)
    g('ldm r1!, {r4, r5}', 'rev r6, r4', 'rev r4, r5', 'stm r2!, {r4, r6}', 'subs r3, #1',
      f'bne {lw}')
    # V = H
    g(f'ldr r0, [sp, #{HP}]', f'add r1, sp, #{VOFF}')
    for _ in range(4):
        g('ldm r0!, {r2-r5}', 'stm r1!, {r2-r5}')
    g.code_addr('r7', 'm0c_sha512_K')
    g(f'str r7, [sp, #{KP}]', 'movs r0, #0', f'str r0, [sp, #{GRP}]')
    grp = g.local('group')
    g.label(grp)
    # groups 2, 4, 6, 8 refresh the schedule for the next 16 rounds
    skip = g.local('nosched')
    g(f'ldr r0, [sp, #{GRP}]', 'cmp r0, #2', f'blo {skip}', 'lsrs r1, r0, #1', f'bcs {skip}')
    schedule(g)
    g.label(skip)
    g(f'ldr r0, [sp, #{GRP}]', 'lsls r0, r0, #6', 'movs r1, #64', 'ands r0, r1',
      f'add r6, sp, #{WOFF}', 'adds r6, r0', f'ldr r7, [sp, #{KP}]')
    for r in range(8):
        round_body(g, r)
    g(f'str r7, [sp, #{KP}]', f'ldr r0, [sp, #{GRP}]', 'adds r0, #1', f'str r0, [sp, #{GRP}]',
      'cmp r0, #10', f'beq {grp}_end', f'b {grp}')
    g.label(f'{grp}_end')
    # H += V
    g(f'ldr r0, [sp, #{HP}]', f'add r1, sp, #{VOFF}')
    for _ in range(8):
        g('ldm r1!, {r2, r3}', 'ldr r4, [r0]', 'ldr r5, [r0, #4]', 'adds r2, r4', 'adcs r3, r5',
          'stm r0!, {r2, r3}')
    g(f'add sp, #{BFRAME}', 'pop {pc}')
    g.endfunc(name)


def emit_init(g):
    name = 'm0c_sha512_init'
    g.func(name)
    g('push {lr}', 'mov r12, r0', f'adds r0, #{CTX_H}')
    g.code_addr('r1', 'm0c_sha512_IV')
    for _ in range(4):
        g('ldm r1!, {r2-r5}', 'stm r0!, {r2-r5}')
    g('mov r0, r12', 'movs r1, #0', f'str r1, [r0, #{CTX_N}]', 'pop {pc}')
    g.endfunc(name)


def emit_update(g):
    """Byte copy into BUF; a full buffer is compressed in place."""
    name = 'm0c_sha512_update'
    g.func(name)
    top, inner, full, done = (g.local(s) for s in ('upd', 'updb', 'updf', 'updd'))
    g('push {lr}', 'sub sp, #12')
    g.label(top)
    g('cmp r2, #0', f'beq {done}', f'ldr r3, [r0, #{CTX_N}]', 'movs r4, #127', 'ands r4, r3',
      f'adds r4, #{CTX_BUF}', f'movs r6, #{CTX_BUF + 128}')
    g.label(inner)
    g('ldrb r5, [r1]', 'strb r5, [r0, r4]', 'adds r1, #1', 'adds r4, #1', 'adds r3, #1',
      'subs r2, #1', f'beq {full}', 'cmp r4, r6', f'bne {inner}')
    g.label(full)
    g(f'str r3, [r0, #{CTX_N}]', 'cmp r4, r6', f'bne {done}',
      'str r0, [sp, #0]', 'str r1, [sp, #4]', 'str r2, [sp, #8]',
      f'movs r1, #{CTX_BUF}', 'adds r1, r0', f'adds r0, #{CTX_H}',
      'bl m0c_sha512_block',
      'ldr r0, [sp, #0]', 'ldr r1, [sp, #4]', 'ldr r2, [sp, #8]', f'b {top}')
    g.label(done)
    g('add sp, #12', 'pop {pc}')
    g.endfunc(name)


def emit_final(g):
    name = 'm0c_sha512_final'
    g.func(name)
    z1, z2, nopad, out = (g.local(s) for s in ('fz', 'fz', 'fnp', 'fout'))
    g('push {lr}', 'sub sp, #8', 'str r0, [sp, #0]', 'str r1, [sp, #4]',
      f'ldr r3, [r0, #{CTX_N}]', 'movs r4, #127', 'ands r4, r3', f'adds r4, #{CTX_BUF}',
      'movs r5, #0x80', 'strb r5, [r0, r4]', 'adds r4, #1', 'movs r5, #0',
      f'movs r6, #{CTX_BUF + 112}', 'cmp r4, r6', f'bls {nopad}',
      f'movs r6, #{CTX_BUF + 128}')
    g.label(z1)
    g('cmp r4, r6', f'beq {z1}_x', 'strb r5, [r0, r4]', 'adds r4, #1', f'b {z1}')
    g.label(f'{z1}_x')
    g(f'movs r1, #{CTX_BUF}', 'adds r1, r0', f'adds r0, #{CTX_H}', 'bl m0c_sha512_block',
      'ldr r0, [sp, #0]', f'movs r4, #{CTX_BUF}', 'movs r5, #0', f'movs r6, #{CTX_BUF + 112}')
    g.label(nopad)
    g.label(z2)
    g('cmp r4, r6', f'beq {z2}_x', 'strb r5, [r0, r4]', 'adds r4, #1', f'b {z2}')
    g.label(f'{z2}_x')
    # 128-bit big-endian bit length: 8 zero bytes, then N * 8 as a 64-bit value
    g(f'ldr r3, [r0, #{CTX_N}]', 'lsrs r1, r3, #29', 'lsls r3, r3, #3', 'rev r1, r1', 'rev r3, r3',
      f'movs r4, #{CTX_BUF + 112}', 'adds r4, r0', 'movs r2, #0', 'str r2, [r4, #0]', 'str r2, [r4, #4]', 'str r1, [r4, #8]',
      'str r3, [r4, #12]',
      f'movs r1, #{CTX_BUF}', 'adds r1, r0', f'adds r0, #{CTX_H}', 'bl m0c_sha512_block',
      'ldr r0, [sp, #0]', 'ldr r1, [sp, #4]', f'adds r0, #{CTX_H}', 'movs r7, #8')
    g.label(out)
    g('ldm r0!, {r2, r3}', 'rev r3, r3', 'rev r2, r2', 'stm r1!, {r3}', 'stm r1!, {r2}',
      'subs r7, #1', f'bne {out}', 'add sp, #8', 'pop {pc}')
    g.endfunc(name)


def emit_all(g):
    emit_block(g)
    emit_init(g)
    emit_update(g)
    emit_final(g)
