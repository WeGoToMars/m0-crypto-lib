#!/usr/bin/env python3
"""Generate tests/ed25519_vectors.h: expected values for the on-target Ed25519 test.

    python3 -P tools/gen_ed25519_vectors.py > tests/ed25519_vectors.h

Sources of the vectors (`source` in the header):
  0 RFC 8032 section 7.1: tests 1, 2, 3, 1024 and SHA(abc). The bytes are those of the RFC text,
    as the proofs' lean/M0Crypto/Spec/Ed25519Vectors.lean carries them (extracted from
    rfc-editor.org rfc8032.txt, sha256 ed63657f...c4c3); the published values are asserted here.
  1 Derived here from the RFC tests: one change each to a valid (pk, m, sig), namely a flipped
    bit of R, of S, of the message or of pk, S + L, and S with a high bit set.
  2 The verify verdict cases of the proofs' Spec/Ed25519Vectors.lean (ed25519.md section 3, the
    k mod L case and the rejection boundaries y = p, y = 2, x = 0 with the sign bit, S = L) and
    its signature with a caller public key that is not the derived one. The verdict that file
    states for each is asserted here.
  3 Generated here: keys SHA-512("m0-crypto ed25519 vector" || i)[0..32) and pattern messages of
    the lengths at which SHA-512 of prefix || M or of R || A || M changes block count.
  4 Exact R comparison and scalar boundaries with the identity public key, where [k]A is fixed.

Oracles, none of them this library's code:
  - `Spec` below: RFC 8032 section 5.1 transcribed from the proofs' lean/M0Crypto/Spec/Ed25519.lean
    (section 5.1.3 decoding with every rejection, double-and-add, the cofactorless check with
    k mod L, signing with the caller's A).
  - tools/ed25519/edref.py: RFC 8032 section 6 structure, with section 5.1.3 decoding
    (`recover_x_5_1_3`), as the contract states verify.
  - pyca/cryptography (OpenSSL) Ed25519, for the RFC and generated keys and signatures, and for
    the verdicts of sources 0, 1 and 3 (canonical encodings). Sources 2 and 4 use the cofactorless
    contract's rules for small-order points and noncanonical encodings.
Every sign, public-key and verify value is computed by both models and must agree. The overlap
expectations (buffers sharing bytes) come from the same models. Deterministic.
"""
import hashlib
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
import cryptography

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "ed25519"))
import edref  # noqa: E402

SOURCES = ("RFC 8032 7.1", "derived from RFC 8032 7.1", "proofs Spec/Ed25519Vectors.lean",
           "generated", "exact R comparison")
h = bytes.fromhex


class Spec:
    """lean/M0Crypto/Spec/Ed25519.lean in Python integers, in its order and with its names."""
    p = 2 ** 255 - 19
    d = 37095705934669439343138083508754565189542113879843219016388785533085940283555
    L = 2 ** 252 + 27742317777372353535851937790883648493

    @classmethod
    def fsub(c, a, b):
        return (a + c.p - b % c.p) % c.p

    @classmethod
    def inv(c, x):
        return pow(x, c.p - 2, c.p)

    @classmethod
    def ofXY(c, x, y):
        return (x, y, 1, x * y % c.p)

    @classmethod
    def xy(c, P):
        return (P[0] * c.inv(P[2]) % c.p, P[1] * c.inv(P[2]) % c.p)

    @classmethod
    def add(c, P, Q):
        p = c.p
        A = c.fsub(P[1], P[0]) * c.fsub(Q[1], Q[0]) % p
        B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
        C = P[3] * 2 * c.d * Q[3] % p
        D = P[2] * 2 * Q[2] % p
        E, F, G, H = c.fsub(B, A), c.fsub(D, C), (D + C) % p, (B + A) % p
        return (E * F % p, G * H % p, F * G % p, E * H % p)

    @classmethod
    def scalarMul(c, s, P):
        if s == 0:
            return (0, 1, 1, 0)
        Q = c.scalarMul(s // 2, c.add(P, P))
        return c.add(Q, P) if s % 2 == 1 else Q

    @classmethod
    def B(c):
        return c.ofXY(15112221349535400772501151409588531511454012693041857206046113283949847762202,
                      46316835694926478169428394003475163141307993866256225615783033603165251855960)

    @classmethod
    def encodePoint(c, P):
        x, y = c.xy(P)
        return (y + 2 ** 255 * (x % 2)).to_bytes(32, "little")

    @classmethod
    def decodePoint(c, s):
        p = c.p
        n = int.from_bytes(s, "little")
        x_0, y = n >> 255 & 1, n % 2 ** 255
        if y >= p:
            return None
        u, v = c.fsub(y * y, 1), (c.d * y * y + 1) % p
        x = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
        if v * x * x % p == u:
            pass
        elif v * x * x % p == c.fsub(0, u):
            x = x * pow(2, (p - 1) // 4, p) % p
        else:
            return None
        if x == 0 and x_0 == 1:
            return None
        return c.ofXY(p - x, y) if x_0 != x % 2 else c.ofXY(x, y)

    @classmethod
    def secretScalar(c, hh):
        buf = bytearray(hh[:32])
        buf[0] &= 0xF8
        buf[31] = buf[31] & 0x7F | 0x40
        return int.from_bytes(buf, "little")

    @classmethod
    def publicKey(c, priv):
        return c.encodePoint(c.scalarMul(c.secretScalar(hashlib.sha512(priv).digest()), c.B()))

    @classmethod
    def signWith(c, priv, A, M):
        hh = hashlib.sha512(priv).digest()
        s = c.secretScalar(hh)
        r = int.from_bytes(hashlib.sha512(hh[32:] + M).digest(), "little")
        R = c.encodePoint(c.scalarMul(r % c.L, c.B()))
        k = int.from_bytes(hashlib.sha512(R + A + M).digest(), "little")
        return R + ((r + k * s) % c.L).to_bytes(32, "little")

    @classmethod
    def verify(c, sig, M, A):
        Rs, S = sig[:32], int.from_bytes(sig[32:], "little")
        R, A1 = c.decodePoint(Rs), c.decodePoint(A)
        if R is None or A1 is None:
            return False
        k = int.from_bytes(hashlib.sha512(Rs + A + M).digest(), "little")
        return S < c.L and c.xy(c.scalarMul(S, c.B())) == c.xy(c.add(R, c.scalarMul(k % c.L, A1)))


def public_key(seed, pyca=True):
    pk = Spec.publicKey(seed)
    assert edref.secret_to_public(seed) == pk, seed.hex()
    if pyca:
        assert Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw() == pk
    return pk


def sign_with(seed, A, M, pyca=True):
    sig = Spec.signWith(seed, A, M)
    if A == Spec.publicKey(seed):
        assert edref.sign(seed, M) == sig, (seed.hex(), M.hex())
        if pyca:
            assert Ed25519PrivateKey.from_private_bytes(seed).sign(M) == sig, (seed.hex(), M.hex())
    return sig


def verdict(sig, M, A, pyca):
    v = Spec.verify(sig, M, A)
    assert edref.verify(A, M, sig, edref.recover_x_5_1_3) == v, (sig.hex(), M.hex(), A.hex())
    if pyca:
        try:
            Ed25519PublicKey.from_public_bytes(A).verify(sig, M)
            ok = True
        except InvalidSignature:
            ok = False
        assert ok == v, ("pyca", sig.hex(), M.hex(), A.hex())
    return v


RFC = [  # (test, seed, pk, message, signature)
    ("1", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("2", "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("3", "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("1024", "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e", (
         "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98"
         "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8"
         "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
         "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc"
         "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe"
         "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
         "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef"
         "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7"
         "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
         "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2"
         "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24"
         "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
         "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc"
         "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07"
         "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
         "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a"
         "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e"
         "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
         "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c"
         "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8"
         "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
         "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08"
         "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649"
         "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
         "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3"
         "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e"
         "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
         "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5"
         "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1"
         "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
         "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c"
         "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0"),
     "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
     "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"),
    ("SHA(abc)", "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
     "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]
RFC_IDS = {"1": 1, "2": 2, "3": 3, "1024": 1024, "SHA(abc)": 0xABC}

# Spec/Ed25519Vectors.lean, section "Verify verdicts" and "Boundaries".
MSG64 = bytes(range(64))
MSG_ORDER2 = h("1f28ec017b069509")
SIG_IDENTITY = h("01" + "00" * 63)
ORDER2 = h("ec" + "ff" * 30 + "7f")
IDENTITY = h("01" + "00" * 31)
IDENTITY_PLUS_P = h("ee" + "ff" * 30 + "7f")
SIG64 = h("2dc5736c5188aa2a615768c465cf49934f561cbfddc4ebf8cfb6cf323efc2e71"
          "c91b48cb26c2699ce2f56e24ace6dcc51f9cc7fb992a55c833c0889111f4ba03")
CALLER_PK_MSG = b"review caller pk"
CALLER_PK_SIG = h("cb182b6af6b2cd40acfce4212621bc1d5c1768abee6aace9796a54479447eefa"
                  "036796534fc6100a738c38ba959b14273cc06f897531adb19d5ce6777affc30a")


def spec_cases(pk1):
    """(name, sig, M, A, verdict as Spec/Ed25519Vectors.lean states it)."""
    enc = lambda n: n.to_bytes(32, "little")
    L = Spec.L
    return [
        ("valid", SIG64, MSG64, pk1, True),
        ("R bit flipped", h("2cc5736c5188aa2a615768c465cf49934f561cbfddc4ebf8cfb6cf323efc2e71"
                             "c91b48cb26c2699ce2f56e24ace6dcc51f9cc7fb992a55c833c0889111f4ba03"),
         MSG64, pk1, False),
        ("S bit flipped", h("2dc5736c5188aa2a615768c465cf49934f561cbfddc4ebf8cfb6cf323efc2e71"
                             "c91b48cb26c2699ce6f56e24ace6dcc51f9cc7fb992a55c833c0889111f4ba03"),
         MSG64, pk1, False),
        ("S + L", h("2dc5736c5188aa2a615768c465cf49934f561cbfddc4ebf8cfb6cf323efc2e71"
                     "b6ef3d2841257cf4b89266c78ae0bbda1f9cc7fb992a55c833c0889111f4ba13"), MSG64, pk1, False),
        ("message changed", SIG64, MSG64[:63] + b"\x78", pk1, False),
        ("random signature", h("38b4e652e44da7f2370d9e260e27136550a4a3a6d07f5c0c332f8b1224083fd2"
                               "2b902f8911e81818f8c99d5d5d9831957504d90e945de2e8f54ee781cc75f636"),
         MSG64, pk1, False),
        ("pk = R = identity, S = 0", SIG_IDENTITY, MSG64, IDENTITY, True),
        ("pk = (0, -1), R = identity, S = 0", SIG_IDENTITY, MSG_ORDER2, ORDER2, False),
        ("pk = (0, -1) with sign bit set", SIG_IDENTITY, MSG_ORDER2, h("ec" + "ff" * 31), False),
        ("R = identity as y + p", IDENTITY_PLUS_P + bytes(32), MSG64, IDENTITY, False),
        ("pk = identity as y + p", SIG_IDENTITY, MSG64, IDENTITY_PLUS_P, False),
        ("k mod L: pk = (0, -1), m = 01", SIG_IDENTITY, b"\x01", ORDER2, True),
        ("S = L", IDENTITY + enc(L), b"", IDENTITY, False),
        ("R: y = p", enc(Spec.p) + bytes(32), MSG64, pk1, False),
        ("R: y = 2, not a square", enc(2) + bytes(32), MSG64, pk1, False),
        ("R: identity with sign bit", enc(1 + 2 ** 255) + bytes(32), MSG64, pk1, False),
        ("pk: y = p", SIG_IDENTITY, MSG64, enc(Spec.p), False),
        ("pk: y = 2, not a square", SIG_IDENTITY, MSG64, enc(2), False),
        ("pk: identity with sign bit", SIG_IDENTITY, MSG64, enc(1 + 2 ** 255), False),
        ("R: canonical point of order two", ORDER2 + bytes(32), b"\x00", ORDER2, True),
        ("R: point of order two with sign bit set", flip(ORDER2, 31, 0x80) + bytes(32), b"\x00", ORDER2, False),
    ]


def flip(b, i, bit):
    return b[:i] + bytes([b[i] ^ bit]) + b[i + 1:]


def encoded_r_cases():
    """Signature and expected verdict for A = identity, so the computed point is [S]B."""
    R = Spec.encodePoint(Spec.B())
    S = (1).to_bytes(32, "little")
    last = Spec.L - 1
    return [
        (R + S, True),
        *((flip(R, i, 1) + S, False) for i in range(32)),
        (flip(R, 31, 0x80) + S, False),
        (flip(IDENTITY, 31, 0x80) + bytes(32), False),
        (Spec.encodePoint(Spec.scalarMul(last, Spec.B())) + last.to_bytes(32, "little"), True),
        (R + (Spec.L + 1).to_bytes(32, "little"), False),
    ]


# SHA-512 of prefix || M (32 + n bytes) and of R || A || M (64 + n bytes) takes one more block
# at n = 80, 208 and at n = 48, 176. The lengths around them, and 0 and 1.
GEN_LENGTHS = [0, 1, 47, 48, 63, 64, 79, 80, 111, 112, 127, 128, 129, 175, 176, 207, 208, 255, 256]


def gen_seed(i):
    return hashlib.sha512(b"m0-crypto ed25519 vector" + bytes([i])).digest()[:32]


def pattern(n, k):
    return bytes((i * 251 + 13 + 7 * k) & 0xFF for i in range(n))


# Overlap tests: a 256-byte region R[i] = ED25519_REGION(i) except R[64..128) = test 1's
# seed || pk (sk at R + 64).
REGION_LEN, SK_OFF, OV_MSG_LEN = 256, 64, 48
SIGN_DM = [-64, -40, -16, 0, 8, 32, 64, 96]   # message at R + 64 + dm


def region():
    r = bytearray((i * 251 + 13) & 0xFF for i in range(REGION_LEN))
    r[SK_OFF:SK_OFF + 64] = h(RFC[0][1]) + h(RFC[0][2])
    return bytes(r)


def row(b):
    return "{" + ", ".join(f"0x{x:02x}" for x in b) + "}"


def main():
    msgs = bytearray()
    msg_at = {}

    def msg(m):
        if m not in msg_at:
            msg_at[m] = len(msgs)
            msgs.extend(m)
        return msg_at[m], len(m)

    sign_vecs = []     # (seed, pk passed, sig, msg, derived, source, id)
    verify_vecs = []   # (pk, sig, msg, expect, source, id)
    for name, seed, pk, m, sig in RFC:
        seed, pk, m, sig = h(seed), h(pk), h(m), h(sig)
        assert public_key(seed) == pk, f"RFC 8032 test {name} public key"
        assert sign_with(seed, pk, m) == sig, f"RFC 8032 test {name} signature"
        assert verdict(sig, m, pk, True), f"RFC 8032 test {name} verify"
        sign_vecs.append((seed, pk, sig, m, 1, 0, RFC_IDS[name]))
        verify_vecs.append((pk, sig, m, True, 0, RFC_IDS[name]))
    # Source 1: changes to each RFC test. id = RFC id * 16 + change.
    L = Spec.L
    for name, seed, pk, m, sig in RFC:
        pk, m, sig = h(pk), h(m), h(sig)
        base = RFC_IDS[name] * 16
        S = int.from_bytes(sig[32:], "little")
        changes = [(1, flip(sig, 0, 0x01), m, pk), (2, flip(sig, 31, 0x80), m, pk),
                   (3, flip(sig, 32, 0x01), m, pk), (4, flip(sig, 63, 0x10), m, pk),
                   (5, sig[:32] + (S + L).to_bytes(32, "little"), m, pk),
                   (6, sig, m, flip(pk, 0, 0x01))]
        if m:
            changes += [(7, sig, flip(m, 0, 0x01), pk), (8, sig, flip(m, len(m) - 1, 0x80), pk)]
        for k, s2, m2, pk2 in changes:
            canonical = Spec.decodePoint(pk2) is not None and Spec.decodePoint(s2[:32]) is not None
            v = verdict(s2, m2, pk2, canonical and k != 5)
            assert not v, f"RFC test {name} change {k} accepted"
            verify_vecs.append((pk2, s2, m2, False, 1, base + k))
    # Source 2: the verify verdicts and the caller public key of Spec/Ed25519Vectors.lean.
    seed1, pk1 = h(RFC[0][1]), h(RFC[0][2])
    assert sign_with(seed1, pk1, MSG64) == SIG64
    sign_vecs.append((seed1, pk1, SIG64, MSG64, 1, 2, 1))
    assert sign_with(seed1, bytes(32), CALLER_PK_MSG) == CALLER_PK_SIG
    sign_vecs.append((seed1, bytes(32), CALLER_PK_SIG, CALLER_PK_MSG, 0, 2, 2))
    for i, (case, sig, m, A, want) in enumerate(spec_cases(pk1)):
        assert verdict(sig, m, A, False) == want, f"spec case {case}"
        verify_vecs.append((A, sig, m, want, 2, i + 1))
    spec_names = [c[0] for c in spec_cases(pk1)]
    for i, (sig, want) in enumerate(encoded_r_cases(), 1):
        assert verdict(sig, MSG64, IDENTITY, False) == want, f"exact R case {i}"
        verify_vecs.append((IDENTITY, sig, MSG64, want, 4, i))
    # Source 3: generated keys and message lengths.
    for i, n in enumerate(GEN_LENGTHS):
        seed = gen_seed(i)
        pk = public_key(seed)
        m = pattern(n, i)
        sig = sign_with(seed, pk, m)
        assert verdict(sig, m, pk, True)
        sign_vecs.append((seed, pk, sig, m, 1, 3, n))
        verify_vecs.append((pk, sig, m, True, 3, n))

    reg = region()
    seed_r, pk_r = reg[SK_OFF:SK_OFF + 32], reg[SK_OFF + 32:SK_OFF + 64]
    assert public_key(seed_r) == pk_r
    sign_overlap = [sign_with(seed_r, pk_r, reg[SK_OFF + dm:SK_OFF + dm + OV_MSG_LEN])
                    for dm in SIGN_DM]
    # Verify overlap: V = M || sig, with M of 100 bytes holding pk at M[20..52).
    vseed = gen_seed(200)
    vpk = public_key(vseed)
    vm = bytearray(pattern(100, 200))
    vm[20:52] = vpk
    vm = bytes(vm)
    vsig = sign_with(vseed, vpk, vm)
    V = vm + vsig
    verify_overlap = []   # (sig_off, msg_off, n, pk_off, expect)
    for so, mo, n, po in [(100, 0, 100, 20), (100, 0, 164, 20), (100, 100, 64, 20),
                          (100, 20, 32, 20), (100, 0, 100, 100), (100, 0, 0, 20)]:
        v = verdict(V[so:so + 64], V[mo:mo + n], V[po:po + 32], False)
        verify_overlap.append((so, mo, n, po, v))
    assert verify_overlap[0][4] and sum(x[4] for x in verify_overlap) == 1

    for v in sign_vecs:
        msg(v[3])
    for v in verify_vecs:
        msg(v[2])
    assert len(msgs) < 65536
    print("/* Generated by tools/gen_ed25519_vectors.py; do not edit. Test image only.")
    print(" * RFC 8032 section 7.1 tests 1, 2, 3, 1024 and SHA(abc), changes to them, the verdict")
    print(" * cases of the proofs' Spec/Ed25519Vectors.lean, exact R comparison and generated keys. Every value was")
    print(" * computed by a transcription of the proofs' Spec/Ed25519.lean and by tools/ed25519/edref.py")
    print(f" * (section 5.1.3 decoding); keys, signatures and canonical verdicts also by pyca/cryptography {cryptography.__version__}.")
    print(" */")
    print("#include <stdint.h>")
    print()
    print("/* source: " + ", ".join(f"{i} = {s}" for i, s in enumerate(SOURCES)) + ".")
    print(" * id: RFC test number (0xabc: SHA(abc)); for source 1 the RFC id * 16 + change (1 R bit 0,")
    print(" * 2 R bit 255, 3 S bit 0, 4 S bit 252, 5 S + L, 6 pk bit 0, 7 m bit 0, 8 last m bit 7);")
    print(" * for source 2 the case number below; for source 3 the message length;")
    print(" * for source 4: valid R, bit 0 flipped in each byte, sign bit flipped,")
    print(" * identity with sign bit set, S = L - 1, S = L + 1. */")
    print("/* Source 2 verify cases: " + "; ".join(f"{i + 1} {n}" for i, n in enumerate(spec_names)) + ". */")
    print(f"static const uint8_t ed25519_msgs[{len(msgs)}] = {{")
    for i in range(0, len(msgs), 16):
        print("    " + ", ".join(f"0x{x:02x}" for x in msgs[i:i + 16]) + ",")
    print("};")
    print()
    print("/* sk = seed || pk. derived: pk is the public key of seed (pubkey is tested on it). */")
    print("struct ed25519_sign_vec { uint8_t seed[32], pk[32], sig[64]; uint16_t msg, len;")
    print("    uint8_t derived, source; uint16_t id; };")
    print(f"#define ED25519_SIGN_COUNT {len(sign_vecs)}")
    print("static const struct ed25519_sign_vec ed25519_sign_vecs[ED25519_SIGN_COUNT] = {")
    for seed, pk, sig, m, der, src, i in sign_vecs:
        off, n = msg(m)
        print(f"    {{{row(seed)}, {row(pk)}, {row(sig)}, {off}, {n}, {der}, {src}, 0x{i:x}}},")
    print("};")
    print()
    print("/* expect: the return value of m0c_ed25519_verify, 0 (accept) or -1. */")
    print("struct ed25519_verify_vec { uint8_t pk[32], sig[64]; uint16_t msg, len; int8_t expect;")
    print("    uint8_t source; uint16_t id; };")
    print(f"#define ED25519_VERIFY_COUNT {len(verify_vecs)}")
    print("static const struct ed25519_verify_vec ed25519_verify_vecs[ED25519_VERIFY_COUNT] = {")
    for pk, sig, m, ok, src, i in verify_vecs:
        off, n = msg(m)
        print(f"    {{{row(pk)}, {row(sig)}, {off}, {n}, {0 if ok else -1}, {src}, 0x{i:x}}},")
    print("};")
    print(f"#define ED25519_ACCEPT_COUNT {sum(1 for v in verify_vecs if v[3])}")
    print()
    print(f"/* Overlap: a {REGION_LEN}-byte region, R[i] = ED25519_REGION(i) except R[{SK_OFF}..{SK_OFF + 64}) = ed25519_region_sk")
    print(f" * (RFC 8032 test 1 seed || pk). sk = R + {SK_OFF}; ed25519_sign_overlap[j] is the signature of the")
    print(f" * {OV_MSG_LEN} bytes at R + {SK_OFF} + ed25519_sign_dm[j], as they are at entry. */")
    print(f"#define ED25519_REGION_LEN {REGION_LEN}")
    print(f"#define ED25519_SK_OFF {SK_OFF}")
    print(f"#define ED25519_OV_MSG_LEN {OV_MSG_LEN}")
    print("#define ED25519_REGION(i) ((uint8_t)((i) * 251u + 13u))")
    print(f"static const uint8_t ed25519_region_sk[64] = {row(seed_r + pk_r)};")
    print(f"#define ED25519_SIGN_DM_COUNT {len(SIGN_DM)}")
    print(f"static const int16_t ed25519_sign_dm[ED25519_SIGN_DM_COUNT] = {{{', '.join(map(str, SIGN_DM))}}};")
    print("static const uint8_t ed25519_sign_overlap[ED25519_SIGN_DM_COUNT][64] = {")
    for s in sign_overlap:
        print(f"    {row(s)},")
    print("};")
    print()
    print(f"/* Verify overlap: V = M || sig ({len(V)} bytes), M of 100 bytes with the public key at M + 20 and")
    print(" * sig its signature. Each case: sig, m and pk offsets into V, n, and the expected result. */")
    print(f"static const uint8_t ed25519_verify_region[{len(V)}] = {row(V)};")
    print("struct ed25519_overlap_vec { uint8_t sig, msg, len, pk; int8_t expect; };")
    print(f"#define ED25519_VERIFY_OVERLAP_COUNT {len(verify_overlap)}")
    print("static const struct ed25519_overlap_vec ed25519_verify_overlap[ED25519_VERIFY_OVERLAP_COUNT] = {")
    for so, mo, n, po, v in verify_overlap:
        print(f"    {{{so}, {mo}, {n}, {po}, {0 if v else -1}}},")
    print("};")


if __name__ == "__main__":
    main()
