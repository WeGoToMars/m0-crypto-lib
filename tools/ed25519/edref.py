"""Python references for the Ed25519 unit (tools/gen_ed25519.py).

Signing and verification follow the structure of RFC 8032 section 6. Verification takes
the decoding as a parameter: `recover_x` is section 6, `recover_x_5_1_3` is section
5.1.3, which the unit implements. The unit's flash tables are generated here.
"""
import hashlib

p = 2**255 - 19
q = L = 2**252 + 27742317777372353535851937790883648493


def modp_inv(x):
    return pow(x, p - 2, p)


d = -121665 * modp_inv(121666) % p
d2 = 2 * d % p
sqrt_m1 = pow(2, (p - 1) // 4, p)


def sha512(s):
    return hashlib.sha512(s).digest()


def sha512_modq(s):
    return int.from_bytes(sha512(s), 'little') % q


# --- RFC 8032 section 6 structure: extended coordinates, unified addition ------
def point_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def point_equal(P, Q):
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    if (P[1] * Q[2] - Q[1] * P[2]) % p != 0:
        return False
    return True


def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * modp_inv(d * y * y + 1)     # not reduced, as in RFC 8032 section 6
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


g_y = 4 * modp_inv(5) % p
g_x = recover_x(g_y, 0)
Gpt = (g_x, g_y, 1, g_x * g_y % p)


def recover_x_5_1_3(y, sign):
    """RFC 8032 section 5.1.3 decoding (one exponentiation), as the unit implements."""
    if y >= p:
        return None
    u, v = (y * y - 1) % p, (d * y * y + 1) % p
    x = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
    vxx = v * x * x % p
    if vxx == u:
        pass
    elif vxx == (-u) % p:
        x = x * sqrt_m1 % p
    else:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def point_compress(P):
    zinv = modp_inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, 'little')


def point_decompress(s, recover=None):
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = (recover or recover_x)(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def secret_expand(secret):
    h = sha512(secret)
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a, h[32:]


def secret_to_public(secret):
    a, _ = secret_expand(secret)
    return point_compress(point_mul(a, Gpt))


def sign(secret, msg):
    a, prefix = secret_expand(secret)
    A = point_compress(point_mul(a, Gpt))
    r = sha512_modq(prefix + msg)
    R = point_mul(r, Gpt)
    Rs = point_compress(R)
    h = sha512_modq(Rs + A + msg)
    s = (r + h * a) % q
    return Rs + int.to_bytes(s, 32, 'little')


def verify(public, msg, signature, recover=None):
    A = point_decompress(public, recover)
    if A is None:
        return False
    Rs = signature[:32]
    R = point_decompress(Rs, recover)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], 'little')
    if s >= q:
        return False
    h = sha512_modq(Rs + public + msg)
    sB = point_mul(s, Gpt)
    hA = point_mul(h, A)
    return point_equal(sB, point_add(R, hA))


# --- tables ------------------------------------------------------------------
def fe_words(x):
    x %= p
    return [(x >> (32 * i)) & 0xffffffff for i in range(8)]


def affine(P):
    zi = modp_inv(P[2])
    return P[0] * zi % p, P[1] * zi % p


def niels(P):
    x, y = affine(P)
    return [(y + x) % p, (y - x) % p, d2 * x * y % p]


def table_comb(ncombs):
    """Signed comb (Hamburg 2012): comb c, entry j = 2^(d(4c+3)) B + sum_{k<3} (2 j_k - 1) 2^(d(4c+k)) B,
    with d = 64 / ncombs. An entry with the top tooth negative is the negation of entry 7 - j."""
    dd = 64 // ncombs
    rows = []
    for c in range(ncombs):
        row = []
        for j in range(8):
            v = 2 ** (dd * (4 * c + 3)) + sum((2 * ((j >> k) & 1) - 1) * 2 ** (dd * (4 * c + k))
                                              for k in range(3))
            row.append(niels(point_mul(v, Gpt)))
        rows.append(row)
    return rows


def wnaf(k, w):
    """Right-to-left windowed NAF digits[256] of 0 <= k < 2^255, as m0c_sc_wnaf computes them."""
    bits = [(k >> i) & 1 for i in range(256)]
    d, bit, carry = [0] * 256, 0, 0
    while bit < 256:
        if bits[bit] == carry:
            bit += 1
            continue
        now = min(w, 256 - bit)
        word = carry + sum(bits[bit + j] << j for j in range(now))
        carry = (word >> (w - 1)) & 1
        d[bit] = word - (carry << w)
        bit += now
    assert carry == 0 and sum(x << i for i, x in enumerate(d)) == k
    assert all(x == 0 or (x & 1 and abs(x) < 1 << (w - 1)) for x in d)
    return d


def table_odd_b():
    """Odd multiples 1, 3, ..., 15 of B for the width-5 windowed NAF of s."""
    return [niels(point_mul(2 * k + 1, Gpt)) for k in range(8)]


MU = 2**512 // L
