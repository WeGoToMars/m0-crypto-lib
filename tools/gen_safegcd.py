#!/usr/bin/env python3
"""Emit the safegcd candidates for X25519 or Ed25519."""
# SPDX-License-Identifier: MIT
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_ed25519 as ed
import gen_x25519 as x
import safegcd

INV = 'm0c_fe_inv'
CANON = 'm0c_inv_canon'
SUB = 'm0c_inv_sub'
SELECT = 'm0c_inv_select'
PARK_X2 = x.LV_OUT - 32
BORROW = safegcd.FRAME - PARK_X2
assert 0 < BORROW <= x.CALLEE_STACK
assert x.S['Z2'] + BORROW + 32 <= safegcd.OUT


def copy_stack_field(g, dst, src):
    g(f'add r0, sp, #{dst}', f'add r1, sp, #{src}')
    for _ in range(2):
        g('ldm r1!, {r2-r5}', 'stm r0!, {r2-r5}')


def ladder_inverse(g, z, dst, live_out):
    assert z == dst == 'Z2' and live_out == ['X2', 'Z2']
    copy_stack_field(g, PARK_X2, x.S['X2'])
    g(f'add r0, sp, #{x.S["Z2"]}', 'mov r1, r0', f'sub sp, #{BORROW}',
      f'bl {safegcd.SHARED}', f'add sp, #{BORROW}')
    copy_stack_field(g, x.S['X2'], PARK_X2)


def emit_helpers(g):
    g.func(CANON)
    for _ in range(2):
        g('ldm r1!, {r2-r5}', 'stm r0!, {r2-r5}')
    g('subs r0, #32')
    x.canon_body(g)
    g('bx lr')
    g.endfunc(CANON)
    g.func(SUB)
    x.fe_sub_body(g)
    g('bx lr')
    g.endfunc(SUB)
    g.func(SELECT)
    g('mov r7, r3')
    x.select_words(g)
    g('bx lr')
    g.endfunc(SELECT)
    safegcd.emit_shared(g, CANON, SUB, SELECT)


def emit_ed_helpers(g):
    g.func(INV)
    g('push {r3, lr}', f'sub sp, #{safegcd.FRAME}', f'bl {safegcd.SHARED}',
      f'add sp, #{safegcd.FRAME}', 'pop {r3, pc}')
    g.endfunc(INV)
    emit_helpers(g)


def generate(variant):
    if variant == 'x25519':
        return x.emit_all(ladder_inverse, emit_helpers).replace('tools/gen_x25519.py', 'tools/gen_safegcd.py')
    asm, _ = ed.emit_unit(variant, inversion_entry=INV, inversion_helpers=emit_ed_helpers)
    return asm.replace('tools/gen_ed25519.py', 'tools/gen_safegcd.py')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('variant', choices=['x25519', *ed.VARIANTS])
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    args.output.write_text(generate(args.variant))


if __name__ == '__main__':
    main()
