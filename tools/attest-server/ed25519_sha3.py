"""
RFC 8032 Ed25519 verify, but with SHA3-512 (Keccak) as the inner hash
instead of SHA-512.  Required for Keystone, which substitutes SHA-3 in
its embedded ed25519 reference implementation (see
sdk/src/verifier/ed25519/sign.c -- the `sha3_*` calls).

The code below is the RFC 8032 Appendix A reference, modified only in
the `H()` helper.  Verify-only -- we never sign here, so most of the
sign-side helpers are omitted.
"""

import hashlib

# Curve parameters
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493     # group order L
d = (-121665 * pow(121666, -1, p)) % p
I = pow(2, (p - 1) // 4, p)


def H(m: bytes) -> bytes:
    """Inner hash. Keystone uses SHA3-512 here (RFC standard uses SHA-512)."""
    return hashlib.sha3_512(m).digest()


def Hint(m: bytes) -> int:
    return int.from_bytes(H(m), "little")


def xrecover(y):
    xx = (y * y - 1) * pow(d * y * y + 1, -1, p) % p
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * I) % p
    if x % 2 != 0:
        x = p - x
    return x


By = 4 * pow(5, -1, p) % p
Bx = xrecover(By)
B  = (Bx % p, By % p, 1, (Bx * By) % p)


def edwards_add(P, Q):
    (x1, y1, z1, t1) = P
    (x2, y2, z2, t2) = Q
    A = (y1 - x1) * (y2 - x2) % p
    B_ = (y1 + x1) * (y2 + x2) % p
    C = t1 * 2 * d * t2 % p
    D = z1 * 2 * z2 % p
    E = B_ - A
    F = D - C
    G = D + C
    H_ = B_ + A
    x3 = E * F
    y3 = G * H_
    t3 = E * H_
    z3 = F * G
    return (x3 % p, y3 % p, z3 % p, t3 % p)


def scalarmult(P, e):
    if e == 0:
        return (0, 1, 1, 0)
    Q = scalarmult(P, e // 2)
    Q = edwards_add(Q, Q)
    if e & 1:
        Q = edwards_add(Q, P)
    return Q


def encodepoint(P):
    (x, y, z, t) = P
    zi = pow(z, -1, p)
    x = (x * zi) % p
    y = (y * zi) % p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes((sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32)))


def decodeint(s: bytes) -> int:
    return int.from_bytes(s, "little")


def decodepoint(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = xrecover(y)
    if x & 1 != (s[31] >> 7) & 1:
        x = p - x
    P = (x, y, 1, (x * y) % p)
    if not isoncurve(P):
        raise ValueError("decoded point not on curve")
    return P


def isoncurve(P):
    (x, y, z, t) = P
    return (z % p != 0
            and (x * y) % p == (z * t) % p
            and (y * y - x * x - z * z - d * t * t) % p == 0)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    if len(public_key) != 32:
        return False
    try:
        R = decodepoint(signature[:32])
        A = decodepoint(public_key)
    except Exception:
        return False
    S = decodeint(signature[32:])
    h = Hint(signature[:32] + public_key + message) % q
    return scalarmult(B, S) == edwards_add(R, scalarmult(A, h))
