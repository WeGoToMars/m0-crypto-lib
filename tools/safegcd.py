"""Shared Cortex-M0+ half-delta inversion emitter."""
# SPDX-License-Identifier: MIT

STEPS = 14
BATCHES = 43
LIMBS = 17
VECTOR_BYTES = LIMBS * 4
F, G, D, E, TEMP = (i * VECTOR_BYTES for i in range(5))
OUT, DELTA, COUNT, MATRIX = (5 * VECTOR_BYTES + i * 4 for i in range(4))
FRAME = 376
RET = FRAME - 4
CORRECTION = pow(19, -1, 1 << STEPS)
SHARED = 'm0c_fe_inv_shared'
MATRIX_FN = 'm0c_inv_matrix'
FOLD_FN = 'm0c_inv_fold'
EXACT_FN = 'm0c_inv_row_exact'
MOD_FN = 'm0c_inv_row_mod'
CORRECTION_WORD = 'm0c_inv_correction'
LOOP_PHASES = ((F, D, TEMP), (TEMP, F, D), (D, TEMP, F))
assert BATCHES % len(LOOP_PHASES) == 1
assert MATRIX + 16 <= RET


def emit_matrix(g):
    g.func(MATRIX_FN)
    g('movs r3, #1', 'movs r4, #1', 'lsls r4, r4, #16')
    for _ in range(STEPS):
        g('rsbs r5, r2, #0', 'asrs r5, r5, #31', 'lsls r7, r1, #31', 'asrs r7, r7, #31',
          'mov r6, r0', 'eors r6, r5', 'subs r6, r5', 'ands r6, r7', 'adds r1, r6',
          'mov r6, r3', 'eors r6, r5', 'subs r6, r5', 'ands r6, r7', 'adds r4, r6',
          'ands r5, r7', 'mov r6, r1', 'ands r6, r5', 'adds r0, r6',
          'mov r6, r4', 'ands r6, r5', 'adds r3, r6',
          'eors r2, r5', 'subs r2, r5', 'adds r2, #2', 'asrs r1, r1, #1', 'lsls r3, r3, #1')
    g('sxth r5, r4', 'subs r6, r4, r5', 'asrs r6, r6, #16',
      'sxth r7, r3', 'subs r4, r3, r7', 'asrs r4, r4, #16', 'mov r3, r7', 'bx lr')
    g.endfunc(MATRIX_FN)


def emit_row(g, modular):
    name = MOD_FN if modular else EXACT_FN
    g.func(name)
    g('mov r12, lr', 'mov r7, r0', 'mov r8, r1', 'mov r10, r2', 'mov r2, r3', 'mov r3, r4')
    if modular:
        g('mov lr, r5', 'movs r6, #19', 'muls r6, r5', 'rsbs r6, r6, #0', 'mov r11, r6')
    g('movs r5, #0')
    for i in range(LIMBS):
        g('mov r6, r8', f'ldr r0, [r6, #{4*i}]', 'mov r6, r10', f'ldr r1, [r6, #{4*i}]',
          'muls r0, r2', 'muls r1, r3', 'adds r0, r1', 'adds r0, r5')
        if modular and i == 0:
            g('mov r6, r11', 'adds r0, r6')
        if modular and i == 15:
            g('mov r6, lr', 'lsls r6, r6, #15', 'adds r0, r6')
        g('asrs r5, r0, #16', 'uxth r0, r0')
        if i:
            g('lsls r1, r0, #2', 'orrs r1, r4', 'uxth r1, r1', f'str r1, [r7, #{4*(i-1)}]')
        g('lsrs r4, r0, #14')
    g('lsls r5, r5, #2', 'orrs r4, r5', f'str r4, [r7, #{4*(LIMBS-1)}]', 'bx r12')
    g.endfunc(name)


def emit_fold(g):
    g.func(FOLD_FN)
    g('ldr r1, [r0, #64]', 'lsls r1, r1, #1', 'ldr r2, [r0, #60]', 'lsrs r3, r2, #15',
      'adds r1, r3', 'lsls r2, r2, #17', 'lsrs r2, r2, #17', 'str r2, [r0, #60]',
      'movs r2, #19', 'muls r1, r2')
    for i in range(LIMBS - 1):
        g(f'ldr r2, [r0, #{4*i}]', 'adds r1, r2', 'uxth r2, r1',
          f'str r2, [r0, #{4*i}]', 'asrs r1, r1, #16')
    g('str r1, [r0, #64]', 'bx lr')
    g.endfunc(FOLD_FN)


def emit_init(g, canon):
    g('mov r3, lr', f'str r3, [sp, #{RET}]', f'str r0, [sp, #{OUT}]',
      f'add r0, sp, #{TEMP}', f'bl {canon}')
    # Capture as canonical before touching the bank. The X25519 input can be in it.
    clear = g.local('izero')
    g('mov r0, sp', 'movs r1, #0', 'movs r2, #0', 'movs r3, #0', 'movs r4, #0',
      f'movs r5, #{4 * VECTOR_BYTES // 16}')
    g.label(clear)
    g('stm r0!, {r1-r4}', 'subs r5, #1', f'bne {clear}')
    g('movs r0, #1', f'str r0, [sp, #{E}]', f'str r0, [sp, #{DELTA}]',
      f'movs r0, #{1 + (BATCHES-1)//len(LOOP_PHASES)}', f'str r0, [sp, #{COUNT}]')
    for i in range(8):
        g(f'ldr r0, [sp, #{TEMP+4*i}]', 'uxth r1, r0', 'lsrs r0, r0, #16',
          f'str r1, [sp, #{G+8*i}]', f'str r0, [sp, #{G+8*i+4}]')
    g('mov r7, sp', 'movs r0, #0', 'mvns r0, r0', 'uxth r0, r0',
      'movs r1, r0', 'movs r2, r0', 'movs r3, r0', 'subs r0, #18',
      'stm r7!, {r0-r3}', 'movs r0, r1', 'stm r7!, {r0-r3}', 'stm r7!, {r0-r3}',
      'lsrs r3, r3, #1', 'stm r7!, {r0-r3}')


def emit_batch(g, f, d, free):
    g(f'ldr r0, [sp, #{f}]', f'ldr r1, [sp, #{G}]', f'ldr r2, [sp, #{DELTA}]',
      f'ldr r7, [sp, #{f+4}]', 'lsls r7, r7, #16', 'orrs r0, r7',
      f'ldr r7, [sp, #{G+4}]', 'lsls r7, r7, #16', 'orrs r1, r7', f'bl {MATRIX_FN}',
      f'str r2, [sp, #{DELTA}]', f'add r0, sp, #{MATRIX}', 'stm r0!, {r3-r6}')
    for out, x, y, coeff, modular in ((free, f, G, 0, False), (G, f, G, 2, False),
                                       (f, d, E, 0, True), (E, d, E, 2, True)):
        g(f'add r0, sp, #{out}', f'add r1, sp, #{x}', f'add r2, sp, #{y}',
          f'ldr r3, [sp, #{MATRIX+4*coeff}]', f'ldr r4, [sp, #{MATRIX+4*coeff+4}]')
        if modular:
            g('ldr r5, [r1]', 'ldr r6, [r2]', 'muls r5, r3', 'muls r6, r4', 'adds r5, r6',
              f'ldr r6, {CORRECTION_WORD}', 'muls r5, r6', f'lsls r5, r5, #{32-STEPS}',
              f'lsrs r5, r5, #{32-STEPS}', f'bl {MOD_FN}', f'add r0, sp, #{out}', f'bl {FOLD_FN}')
        else:
            g(f'bl {EXACT_FN}')


def emit_final(g, sub, select):
    # Phase zero is last, with d at F and the sign of f at TEMP.
    g(f'add r0, sp, #{F}', f'bl {FOLD_FN}')
    for i in range(8):
        g(f'ldr r0, [sp, #{F+8*i}]', f'ldr r1, [sp, #{F+8*i+4}]',
          'lsls r1, r1, #16', 'orrs r0, r1', f'str r0, [sp, #{F+4*i}]')
    g(f'add r0, sp, #{G}', 'movs r1, #0')
    for i in range(8):
        g(f'str r1, [r0, #{4*i}]')
    g(f'add r0, sp, #{E}', f'add r1, sp, #{G}', 'mov r2, sp', f'bl {sub}',
      f'ldr r3, [sp, #{TEMP + VECTOR_BYTES-4}]', 'asrs r3, r3, #31',
      f'ldr r0, [sp, #{OUT}]', 'mov r1, sp', f'add r2, sp, #{E}', f'bl {select}',
      f'ldr r3, [sp, #{RET}]', 'bx r3')


def emit_shared(g, canon, sub, select):
    """r0=dest, r1=source, caller owns FRAME bytes starting at SP."""
    g.func(SHARED)
    emit_init(g, canon)
    loop, after_first, end = (g.local(label) for label in ('ibatch', 'icont', 'iend'))
    g.label(loop)
    for i, slots in enumerate(LOOP_PHASES):
        g.label(f'm0c_inv_phase{i}')
        emit_batch(g, *slots)
        if i == 0:
            g.label('m0c_inv_count')
            g(f'ldr r0, [sp, #{COUNT}]', 'subs r0, #1', f'str r0, [sp, #{COUNT}]',
              f'bne {after_first}', f'b {end}')
            g.label(after_first)
    g.label('m0c_inv_back')
    g(f'b {loop}')
    g.label(end)
    g.label('m0c_inv_final')
    emit_final(g, sub, select)
    g.endfunc(SHARED)
    g.raw('\t.p2align 2')
    g.label(CORRECTION_WORD)
    g.raw(f'\t.word {CORRECTION}')
    emit_matrix(g)
    emit_row(g, False)
    emit_row(g, True)
    emit_fold(g)


CANON = "m0c_inv_canon"
SUB = "m0c_inv_sub"
SELECT = "m0c_inv_select"

def emit_helpers(g, canon_body, sub_body, select_words):
    g.func(CANON)
    for _ in range(2):
        g('ldm r1!, {r2-r5}', 'stm r0!, {r2-r5}')
    g('subs r0, #32')
    canon_body(g)
    g('bx lr')
    g.endfunc(CANON)
    g.func(SUB)
    sub_body(g)
    g('bx lr')
    g.endfunc(SUB)
    g.func(SELECT)
    g('mov r7, r3')
    select_words(g)
    g('bx lr')
    g.endfunc(SELECT)
    emit_shared(g, CANON, SUB, SELECT)
