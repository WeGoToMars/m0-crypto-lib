"""Small Thumb-1 generator framework for the Ed25519 unit (tools/gen_ed25519.py).

Extends the X25519 generator's line emitter with:
  * literal pools that are flushed before they leave LDR-literal range,
  * PC-relative addresses of code-resident tables without relocations,
  * frame-slot operands and one helper to call field routines on them,
  * a static stack-depth computation over the emitted call graph.
"""
import re


class G:
    POOL_RANGE = 800          # bytes between the first pending literal use and its pool

    def __init__(self):
        self.lines = []
        self.n = 0
        self.pos = 0              # estimated bytes since start (2 per instruction, 4 per bl)
        self.pending = None       # pos of the oldest literal use not yet pooled
        self.costs = None
        self.sec = None

    # -- emission ---------------------------------------------------------
    def __call__(self, *ins):
        for i in ins:
            self.lines.append('\t' + i)
            self.pos += 4 if i.split()[0] == 'bl' else 2
            if i.startswith('ldr') and '=' in i:
                if self.pending is None:
                    self.pending = self.pos
            if self.pending is not None and self.pos - self.pending > self.POOL_RANGE:
                self.flush_pool()

    def flush_pool(self):
        skip = self.local('pool')
        self.lines.append(f'\tb {skip}')
        self.lines.append('\t.p2align 2')
        self.lines.append('\t.ltorg')
        self.lines.append(f'{skip}:')
        self.pos += 2 + 64
        self.pending = None

    def raw(self, s):
        self.lines.append(s)

    def label(self, name):
        self.lines.append(f'{name}:')

    def local(self, stem):
        self.n += 1
        return f'.L{stem}{self.n}'

    def section(self, name):
        self.sec = name

    def func(self, name, glob=False):
        self.raw('')
        self.raw('\t.p2align 2')
        if glob:
            self.raw(f'\t.global {name}')
        self.raw(f'\t.type {name}, %function')
        self.raw('\t.thumb_func')
        self.label(name)

    def endfunc(self, name):
        self.raw('\t.p2align 2')
        self.raw('\t.ltorg')
        self.pending = None
        self.raw(f'\t.size {name}, .-{name}')

    # -- addressing -------------------------------------------------------
    def code_addr(self, reg, label, extra=0):
        """reg = address of label + extra, PC-relative (no relocation)."""
        anchor = self.local('pc')
        self(f'ldr {reg}, =({label} + {extra} - {anchor} - 4)')
        self.label(anchor)
        self(f'add {reg}, pc')

    def sp_addr(self, reg, off):
        assert off % 4 == 0 and off >= 0
        if off <= 1020:
            self(f'add {reg}, sp, #{off}')
        else:
            self(f'add {reg}, sp, #1020')
            rest = off - 1020
            while rest:
                step = min(rest, 252)
                self(f'adds {reg}, #{step}')
                rest -= step

    def const(self, reg, value):
        value &= 0xffffffff
        if value < 256:
            self(f'movs {reg}, #{value}')
        else:
            self(f'ldr {reg}, ={value}')

    def ldr_sp(self, reg, off, tmp=None):
        if off <= 1020:
            self(f'ldr {reg}, [sp, #{off}]')
        else:
            t = tmp or reg
            self.sp_addr(t, off)
            self(f'ldr {reg}, [{t}]')

    def str_sp(self, reg, off, tmp):
        if off <= 1020:
            self(f'str {reg}, [sp, #{off}]')
        else:
            self.sp_addr(tmp, off)
            self(f'str {reg}, [{tmp}]')


class Frame:
    """Named byte slots in a function frame (offsets from SP after the prologue)."""

    def __init__(self):
        self.size = 0
        self.slots = {}

    def alloc(self, name, size):
        assert size % 4 == 0
        self.slots[name] = self.size
        self.size += size
        return self.size - size

    def __getitem__(self, name):
        return self.slots[name]


# Operands for field-routine calls: callables that load an address into a register.
def S(off):
    return lambda g, reg: g.sp_addr(reg, off)


def C(label, extra=0):
    return lambda g, reg: g.code_addr(reg, label, extra)


def P(ptr_off, extra=0):
    """Address held in a frame word, plus a constant."""
    def load(g, reg):
        g.ldr_sp(reg, ptr_off)
        rest = extra
        while rest:
            step = min(rest, 252)
            g(f'adds {reg}, #{step}')
            rest -= step
    return load


def fop(g, fn, d, a, b=None):
    """d = fn(a, b) through m0c_fe_<fn> (r0 = dst, r1 = a, r2 = b)."""
    d(g, 'r0')
    a(g, 'r1')
    if b is not None:
        b(g, 'r2')
    g(f'bl m0c_fe_{fn}')


def prologue(g, frame_size):
    g('push {lr}')
    rest = frame_size
    while rest:
        step = min(rest, 508)
        g(f'sub sp, #{step}')
        rest -= step


def epilogue(g, frame_size):
    rest = frame_size
    while rest:
        step = min(rest, 508)
        g(f'add sp, #{step}')
        rest -= step
    g('pop {pc}')


# ---------------------------------------------------------------------------
# Static stack depth over the emitted unit
# ---------------------------------------------------------------------------

def stack_depths(lines):
    """Per function: own bytes (push + sub sp before the first add sp) and callees."""
    funcs = {}
    cur = None
    for ln in lines:
        m = re.match(r'^\t\.type (\S+), %function', ln)
        if m:
            cur = funcs.setdefault(m.group(1), {'own': 0, 'calls': set(), 'done': False})
            continue
        if cur is None:
            continue
        s = ln.strip()
        if '@ wipe' in s:
            continue
        if s.startswith('push'):
            body = s[s.index('{') + 1:s.index('}')]
            n = 0
            for part in body.split(','):
                part = part.strip()
                if '-' in part:
                    a, b = part.split('-')
                    n += int(b[1:]) - int(a[1:]) + 1
                else:
                    n += 1
            if not cur['done']:
                cur['own'] += 4 * n
        elif s.startswith('sub sp, #') and not cur['done']:
            cur['own'] += int(s.split('#')[1])
        elif s.startswith('add sp, #'):
            cur['done'] = True
        elif s.startswith('bl '):
            cur['calls'].add(s.split()[1])
    memo = {}

    def depth(f):
        if f not in memo:
            info = funcs[f]
            memo[f] = info['own'] + max([depth(c) for c in info['calls']] or [0])
        return memo[f]

    return {f: depth(f) for f in funcs}, funcs
