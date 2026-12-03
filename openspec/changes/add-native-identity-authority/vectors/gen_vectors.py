#!/usr/bin/env python3
"""Vectors and a reference verifier for state chain version 2.

What this is
    A small implementation of the contract in ../design.md, written from
    that text. It builds every record of the fixture from fixed test
    seeds, runs each scenario through the verifier below, and writes the
    result to native-identity-v2.json. With --check it regenerates the
    file in memory and fails if the committed file differs, so the
    fixture cannot drift from the rules written here.

    It is design evidence for change add-native-identity-authority. It is
    not the product verifier. That is owed by identikey-core-quf.4, in
    identikey-protocol, and has to reproduce this file.

Standard library only. CBOR, Ed25519 (RFC 8032, strict profile), the
P-256 point check and single-block BLAKE3 are the short code below.

ML-DSA-87 is not in the standard library. A hybrid record's ML-DSA
signatures are made by ./crosscheck (fips204, seeded keys, seeded
signing) and kept in pq-signatures.txt. This script accepts an ML-DSA
signature only when it is byte-equal to the one that tool made and
verified for the same key and payload. That is a lookup, not a
verification, and it is the one place this file leans on another
program. `--pq-requests` prints what the tool has to sign.

No key here belongs to anyone. The Ed25519 control key is RFC 8032
section 7.1 test 1. Every other seed is
SHA-256("identikey native-identity-history test vector: " + label).

How to run
    python3 gen_vectors.py            # rewrite native-identity-v2.json
    python3 gen_vectors.py --check    # compare, exit non-zero on a difference
    python3 gen_vectors.py --pq-requests   # lines for crosscheck's `sign`
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "native-identity-v2.json")
PQ_KEYS = os.path.join(HERE, "crosscheck-expected.txt")
PQ_SIGS = os.path.join(HERE, "pq-signatures.txt")

VERSION = 2
DOMAIN = "identikey-state/v2"
DOMAIN_HANDOFF = "identikey-state/v2/handoff"
DOMAIN_NEXT = "identikey-state/v2/next"
XID_PREFIX = bytes.fromhex("d99c5682025820")  # 40022([2, bstr(32)]) head

ED25519_PK_LEN = 32
ED25519_SIG_LEN = 64
ML_DSA_87_PK_LEN = 2592
ML_DSA_87_SIG_LEN = 4627
P256_PK_LEN = 33
MAX_RECORD = 65536
MAX_OPERATIONAL = 16
MAX_PRIVILEGES = 8
MAX_NAME = 32
MAX_OP_KEY = 4096
MAX_SIGS = 4


def sha256(b):
    return hashlib.sha256(b).digest()


def seed(label):
    return sha256(("identikey native-identity-history test vector: " + label).encode())


# --------------------------------------------------------------------------
# Canonical CBOR: uint, bstr, tstr, array, text-keyed map (design.md, Encoding)
# --------------------------------------------------------------------------

def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 1 << 8:
        return bytes([major << 5 | 24, n])
    if n < 1 << 16:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 1 << 32:
        return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + n.to_bytes(8, "big")


def enc(v):
    if isinstance(v, bool):
        raise TypeError("no booleans in this subset")
    if isinstance(v, int):
        return _head(0, v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


class Malformed(Exception):
    pass


def dec(data):
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise Malformed("truncated")
        out = data[pos:pos + n]
        pos += n
        return out

    def head():
        first = take(1)[0]
        major, info = first >> 5, first & 31
        if info < 24:
            return major, info
        if info > 27:
            raise Malformed("indefinite or reserved")
        width = 1 << (info - 24)
        n = int.from_bytes(take(width), "big")
        if n < (24 if width == 1 else 1 << (4 * width)):
            raise Malformed("non-minimal integer")
        return major, n

    def value(depth):
        if depth > 8:
            raise Malformed("nesting")
        major, n = head()
        if major == 0:
            return n
        if major == 2:
            return bytes(take(n))
        if major == 3:
            try:
                return take(n).decode("utf-8")
            except UnicodeDecodeError:
                raise Malformed("utf-8")
        if major == 4:
            return [value(depth + 1) for _ in range(n)]
        if major == 5:
            out, prev = {}, None
            for _ in range(n):
                start = pos
                key = value(depth + 1)
                if not isinstance(key, str):
                    raise Malformed("map key is not text")
                kb = data[start:pos]
                if prev is not None and kb <= prev:
                    raise Malformed("map keys out of order or repeated")
                prev = kb
                out[key] = value(depth + 1)
            return out
        raise Malformed("unsupported major type")

    v = value(0)
    if pos != len(data):
        raise Malformed("trailing bytes")
    return v


# --------------------------------------------------------------------------
# Ed25519, RFC 8032, strict profile (identikey-group-v1 section 2.1)
# --------------------------------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if x & 1 != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G_ED = (_GX, _GY, 1, _GX * _GY % P)


def _compress(p):
    zinv = pow(p[2], P - 2, P)
    x, y = p[0] * zinv % P, p[1] * zinv % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def _decompress(s):
    """A point, or None when the 32 bytes are not a canonical encoding."""
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _small_order(p):
    q = _mul(8, p)
    return q[0] % P == 0 and (q[1] - q[2]) % P == 0


def ed25519_key_ok(pk):
    p = _decompress(pk)
    return p is not None and not _small_order(p)


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(secret):
    return _compress(_mul(_expand(secret)[0], G_ED))


def ed25519_sign(secret, msg):
    a, prefix = _expand(secret)
    A = _compress(_mul(a, G_ED))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    R = _compress(_mul(r, G_ED))
    h = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % L
    return R + ((r + h * a) % L).to_bytes(32, "little")


def ed25519_verify(pk, msg, sig):
    if len(sig) != 64 or not ed25519_key_ok(pk):
        return False
    A = _decompress(pk)
    R = _decompress(sig[:32])
    if R is None or _small_order(R):
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % L
    neg_a = (P - A[0], A[1], A[2], P - A[3])
    return _compress(_add(_mul(s, G_ED), _mul(h, neg_a))) == sig[:32]


# --------------------------------------------------------------------------
# P-256 compressed point check (an operational key is only ever listed here)
# --------------------------------------------------------------------------

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def p256_key_ok(pk):
    if len(pk) != P256_PK_LEN or pk[0] not in (2, 3):
        return False
    x = int.from_bytes(pk[1:], "big")
    if x >= P256_P:
        return False
    y2 = (pow(x, 3, P256_P) - 3 * x + P256_B) % P256_P
    y = pow(y2, (P256_P + 1) // 4, P256_P)
    return y * y % P256_P == y2


# --------------------------------------------------------------------------
# BLAKE3 of one block (at most 64 bytes); only for the identifier table
# --------------------------------------------------------------------------

_B3_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
          0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def blake3_one_block(data):
    assert len(data) <= 64
    m = [int.from_bytes(data.ljust(64, b"\0")[i:i + 4], "little") for i in range(0, 64, 4)]
    v = _B3_IV + _B3_IV[:4] + [0, 0, len(data), 1 | 2 | 8]  # start, end, root
    mask = 0xFFFFFFFF

    def rot(x, n):
        return (x >> n | x << (32 - n)) & mask

    def g(a, b, c, d, mx, my):
        v[a] = (v[a] + v[b] + mx) & mask
        v[d] = rot(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & mask
        v[b] = rot(v[b] ^ v[c], 12)
        v[a] = (v[a] + v[b] + my) & mask
        v[d] = rot(v[d] ^ v[a], 8)
        v[c] = (v[c] + v[d]) & mask
        v[b] = rot(v[b] ^ v[c], 7)

    for r in range(7):
        g(0, 4, 8, 12, m[0], m[1])
        g(1, 5, 9, 13, m[2], m[3])
        g(2, 6, 10, 14, m[4], m[5])
        g(3, 7, 11, 15, m[6], m[7])
        g(0, 5, 10, 15, m[8], m[9])
        g(1, 6, 11, 12, m[10], m[11])
        g(2, 7, 8, 13, m[12], m[13])
        g(3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_PERM]
    return b"".join((v[i] ^ v[i + 8]).to_bytes(4, "little") for i in range(8))


# --------------------------------------------------------------------------
# ML-DSA-87 by lookup (see the module text)
# --------------------------------------------------------------------------

def load_pq():
    keys, sigs = {}, {}
    if os.path.exists(PQ_KEYS):
        for line in open(PQ_KEYS):
            name, _, value = line.strip().partition("=")
            if name.startswith("pq-") and name.endswith(".public"):
                keys[name[:-len(".public")]] = bytes.fromhex(value)
    if os.path.exists(PQ_SIGS):
        for line in open(PQ_SIGS):
            parts = line.split()
            if len(parts) == 4:
                label, payload_hash, sig = parts[1], parts[2], bytes.fromhex(parts[3])
                sigs[(label, payload_hash)] = sig
    return keys, sigs


PQ_PUBLIC, PQ_SIGNATURES = load_pq()
PQ_LABEL_OF = {v: k for k, v in PQ_PUBLIC.items()}


def ml_dsa_87_verify(pk, msg, sig):
    label = PQ_LABEL_OF.get(pk)
    known = PQ_SIGNATURES.get((label, sha256(msg).hex()))
    return known is not None and known == sig


# --------------------------------------------------------------------------
# The contract (design.md). Section names are in the comments.
# --------------------------------------------------------------------------

def xid_of(ed25519_pk):
    """Identity: SHA-256 of the bc-components tagged CBOR of the key."""
    return sha256(XID_PREFIX + ed25519_pk)


def payload(unsigned, domain=DOMAIN):
    return enc([domain, unsigned])


def keyset(control):
    return {k: v for k, v in control.items() if k != "next"}


def commitment(control):
    """Pre-rotation: the value a predecessor's `next` has to equal."""
    return sha256(enc([DOMAIN_NEXT, keyset(control)]))


class Reject(Exception):
    def __init__(self, reason):
        self.reason = reason


def _only(m, allowed):
    if not isinstance(m, dict) or any(k not in allowed for k in m):
        raise Reject("malformed")


def _need(cond):
    if not cond:
        raise Reject("malformed")


def parse_record(unsigned):
    """Record shape. Returns the decoded map of a version 2 record."""
    _need(len(unsigned) <= MAX_RECORD)
    try:
        m = dec(unsigned)
    except Malformed:
        raise Reject("malformed")
    _need(isinstance(m, dict) and isinstance(m.get("v"), int))
    if m["v"] != VERSION:
        raise Reject("unsupported-version")
    _only(m, ("v", "xid", "seq", "prev", "control", "operational", "document"))
    _need(isinstance(m.get("xid"), bytes) and len(m["xid"]) == 32)
    _need(isinstance(m.get("seq"), int) and m["seq"] >= 1)
    if m["seq"] == 1:
        _need("prev" not in m)
    else:
        _need(isinstance(m.get("prev"), bytes) and len(m["prev"]) == 32)
    if "document" in m:
        _need(isinstance(m["document"], bytes) and len(m["document"]) == 32)

    c = m.get("control")
    _only(c, ("classical", "pq", "next"))
    cl = c.get("classical")
    _only(cl, ("alg", "key"))
    _need(cl.get("alg") == "ed25519" and isinstance(cl.get("key"), bytes))
    _need(len(cl["key"]) == ED25519_PK_LEN and ed25519_key_ok(cl["key"]))
    if "pq" in c:
        _only(c["pq"], ("alg", "key"))
        _need(c["pq"].get("alg") == "ml-dsa-87" and isinstance(c["pq"].get("key"), bytes))
        _need(len(c["pq"]["key"]) == ML_DSA_87_PK_LEN)
    if "next" in c:
        _need(isinstance(c["next"], bytes) and len(c["next"]) == 32)

    ops = m.get("operational")
    _need(isinstance(ops, list) and len(ops) <= MAX_OPERATIONAL)
    order = []
    for o in ops:
        _only(o, ("alg", "key", "privileges", "not_before", "not_after"))
        alg, key, privs = o.get("alg"), o.get("key"), o.get("privileges")
        _need(isinstance(alg, str) and 1 <= len(alg.encode()) <= MAX_NAME)
        _need(isinstance(key, bytes) and 1 <= len(key) <= MAX_OP_KEY)
        if alg == "ed25519":
            _need(len(key) == ED25519_PK_LEN and ed25519_key_ok(key))
        if alg == "p256":
            _need(p256_key_ok(key))
        if alg == "ml-dsa-87":
            _need(len(key) == ML_DSA_87_PK_LEN)
        _need(isinstance(privs, list) and len(privs) <= MAX_PRIVILEGES)
        for p in privs:
            _need(isinstance(p, str) and 1 <= len(p.encode()) <= MAX_NAME)
        pb = [p.encode() for p in privs]
        _need(all(a < b for a, b in zip(pb, pb[1:])))
        for t in ("not_before", "not_after"):
            if t in o:
                _need(isinstance(o[t], int))
        if "not_before" in o and "not_after" in o:
            _need(o["not_before"] < o["not_after"])
        order.append((alg.encode(), key))
    _need(all(a < b for a, b in zip(order, order[1:])))
    # Roles: a control key of this record is not also listed as operational.
    for ident in control_keys(m):
        if ident[1] in {key for _, key in operational_keys(m)}:
            raise Reject("role-overlap")
    return m


def control_keys(m):
    c = m["control"]
    out = [("ed25519", c["classical"]["key"])]
    if "pq" in c:
        out.append(("ml-dsa-87", c["pq"]["key"]))
    return out


def operational_keys(m):
    return [(o["alg"], o["key"]) for o in m["operational"]]


def parse_sigs(sigs):
    if not isinstance(sigs, list) or len(sigs) > MAX_SIGS:
        raise Reject("malformed")
    for s in sigs:
        _only(s, ("alg", "sig"))
        want = {"ed25519": ED25519_SIG_LEN, "ml-dsa-87": ML_DSA_87_SIG_LEN}.get(s.get("alg"))
        _need(want is not None and isinstance(s.get("sig"), bytes) and len(s["sig"]) == want)
    return sigs


def signed_by(ident, msg, sigs):
    alg, key = ident
    verify = ed25519_verify if alg == "ed25519" else ml_dsa_87_verify
    return any(s["alg"] == alg and verify(key, msg, s["sig"]) for s in sigs)


def check_genesis(m, unsigned, sigs):
    """Genesis."""
    if m["xid"] != xid_of(m["control"]["classical"]["key"]):
        raise Reject("xid-mismatch")
    msg = payload(unsigned)
    if not all(signed_by(k, msg, sigs) for k in control_keys(m)):
        raise Reject("missing-possession")


def check_successor(m, unsigned, sigs, ancestors):
    """Successor. `ancestors` are the decoded records 1..seq-1; the last is the parent."""
    parent = ancestors[-1]
    pc, c = parent["control"], m["control"]
    if "pq" in pc and "pq" not in c:
        raise Reject("pq-removed")
    if "next" in pc:
        same = keyset(c) == keyset(pc) and c.get("next") == pc["next"]
        if not same and commitment(c) != pc["next"]:
            raise Reject("commitment-violated")
    before_control = {key for a in ancestors for _, key in control_keys(a)}
    before_operational = {key for a in ancestors for _, key in operational_keys(a)}
    incoming = [k for k in control_keys(m) if k not in control_keys(parent)]
    for k in incoming:
        if k[1] in before_control or k[1] in before_operational:
            raise Reject("key-reintroduced")
    for k in operational_keys(m):
        if k[1] in before_control:
            raise Reject("key-reintroduced")
    msg = payload(unsigned)
    if not all(signed_by(k, msg, sigs) for k in control_keys(parent)):
        raise Reject("missing-authorization")
    if not all(signed_by(k, msg, sigs) for k in incoming):
        raise Reject("missing-possession")


def parse_handoff(unsigned):
    """Version handoff: the four fields a version 2 reader reads of a later version."""
    _need(len(unsigned) <= MAX_RECORD)
    try:
        m = dec(unsigned)
    except Malformed:
        raise Reject("malformed")
    _need(isinstance(m, dict) and isinstance(m.get("v"), int))
    if m["v"] < VERSION:
        raise Reject("unsupported-version")
    _need(isinstance(m.get("xid"), bytes) and len(m["xid"]) == 32)
    _need(isinstance(m.get("seq"), int) and m["seq"] >= 2)
    _need(isinstance(m.get("prev"), bytes) and len(m["prev"]) == 32)
    return m


class State:
    """Verifier state for one XID. Everything here is durable."""

    def __init__(self, pin=None):
        self.chain = []        # (unsigned, decoded, sigs) for sequence 1..n
        self.handoff = None    # (unsigned, sigs): the accepted handoff at n+1
        self.status = "active"
        self.fork_seq = None
        self.evidence = []     # (unsigned, sigs): valid rivals of accepted records
        self.pin = pin         # (seq, digest) or None

    def head(self):
        return self.chain[-1] if self.chain else None

    def digests(self):
        out = [sha256(u) for u, _, _ in self.chain]
        if self.handoff:
            out.append(sha256(self.handoff[0]))
        return out + [sha256(u) for u, _ in self.evidence]

    def authority(self, classical_sound):
        if self.status != "active" or not self.chain or (self.pin and len(self.chain) < self.pin[0]):
            return None
        head = self.head()[1]
        if not classical_sound and "pq" not in head["control"]:
            return None
        return head

    def summary(self, classical_sound):
        head = self.head()
        auth = self.authority(classical_sound)
        return {
            "status": self.status if self.chain else "empty",
            "head_seq": len(self.chain),
            "head_digest": sha256(head[0]).hex() if head else None,
            "fork_seq": self.fork_seq,
            "evidence": [sha256(u).hex() for u, _ in self.evidence],
            "handoff": sha256(self.handoff[0]).hex() if self.handoff else None,
            "authority": sha256(self.head()[0]).hex() if auth else None,
        }


def install_pin(state, pin):
    """Immutable pin: initial empty active state only, never an overwrite."""
    if state.pin is not None:
        return "duplicate" if state.pin == pin else "rejected:pin-immutable"
    if state.chain or state.status != "active" or state.handoff or state.evidence:
        return "rejected:pin-install-nonempty"
    state.pin = pin
    return "pin-installed"


def observe(state, unsigned, sigs, classical_sound=True, in_pinned_run=False):
    """Verifier: one candidate. Returns the outcome; changes `state` only as it says."""
    try:
        return _observe(state, unsigned, sigs, classical_sound, in_pinned_run)
    except Reject as r:
        return "rejected:" + r.reason


def _observe(state, unsigned, sigs, classical_sound, in_pinned_run):
    sigs = parse_sigs(sigs)
    try:
        m = parse_record(unsigned)
        is_handoff = False
    except Reject as r:
        if r.reason != "unsupported-version":
            raise
        m = parse_handoff(unsigned)
        is_handoff = True

    digest = sha256(unsigned)
    if digest in state.digests():
        return "duplicate"

    seq, n = m["seq"], len(state.chain)
    if state.pin and n < state.pin[0] and not in_pinned_run:
        raise Reject("pin-required")
    if in_pinned_run and seq != n + 1:
        raise Reject("pin-noncontiguous")
    if state.chain and m["xid"] != state.chain[0][1]["xid"]:
        raise Reject("xid-mismatch")
    if seq == 1:
        check_genesis(m, unsigned, sigs)
        classical = True
    else:
        if seq > n + 1 or sha256(state.chain[seq - 2][0]) != m["prev"]:
            return "unlinked"
        ancestors = [d for _, d, _ in state.chain[:seq - 1]]
        parent = ancestors[-1]
        if is_handoff:
            if "next" in parent["control"]:
                raise Reject("commitment-violated")
            msg = payload(unsigned, DOMAIN_HANDOFF)
            if not all(signed_by(k, msg, sigs) for k in control_keys(parent)):
                raise Reject("unsupported-version")
        else:
            check_successor(m, unsigned, sigs, ancestors)
        classical = "pq" not in parent["control"]

    occupied = seq <= n or (seq == n + 1 and state.handoff is not None)

    # Classical soundness: a record only classical keys authorize is neither
    # accepted nor evidence once this verifier stops treating them as sound.
    if classical and not classical_sound and not (in_pinned_run and not occupied):
        raise Reject("classical-unsound")

    if occupied:
        state.evidence.append((unsigned, sigs))
        state.fork_seq = seq if state.fork_seq is None else min(state.fork_seq, seq)
        if state.status == "conflict":
            return "retained"
        state.status = "conflict"
        return "conflict"

    if state.status != "active":
        raise Reject("frozen")
    if state.pin and state.pin[0] == seq and state.pin[1] != digest:
        raise Reject("pin-mismatch")
    if is_handoff:
        state.handoff = (unsigned, sigs)
        state.status = "superseded"
        return "superseded"
    state.chain.append((unsigned, m, sigs))
    return "accepted"


def observe_pinned_run(state, run, classical_sound):
    """Checkpoint: accept a run that ends at the pinned record, or nothing."""
    if state.pin is None or state.status != "active":
        return "rejected:pin-missing"
    seq, digest = state.pin
    n = len(state.chain)
    if n + len(run) != seq or not run or sha256(run[-1][0]) != digest:
        return "rejected:pin-mismatch"
    trial = State(state.pin)
    trial.chain = list(state.chain)
    for unsigned, sigs in run:
        out = observe(trial, unsigned, sigs, classical_sound, in_pinned_run=True)
        if out != "accepted":
            return out
    state.chain = trial.chain
    return "accepted"


# --------------------------------------------------------------------------
# Fixture
# --------------------------------------------------------------------------

RFC8032_1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
ED_SECRETS = {"control-1": RFC8032_1}
for _l in ("control-2", "control-3", "device-1", "device-2"):
    ED_SECRETS[_l] = seed(_l)
ED_PUBLIC = {l: ed25519_public(s) for l, s in ED_SECRETS.items()}
P256_DEVICE = bytes.fromhex("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")

PQ_REQUESTS = []  # (label, payload) pairs the crosscheck tool has to sign


def classical(label):
    return {"alg": "ed25519", "key": ED_PUBLIC[label]}


def pq(label):
    return {"alg": "ml-dsa-87", "key": PQ_PUBLIC[label]}


def op(alg, key, *privileges, **window):
    return dict({"alg": alg, "key": key, "privileges": sorted(privileges)}, **window)


def dev(label):
    return op("ed25519", ED_PUBLIC[label], "auth")


def control(c, q=None, nxt=None):
    out = {"classical": classical(c)}
    if q:
        out["pq"] = pq(q)
    if nxt is not None:
        out["next"] = nxt
    return out


RECORDS = {}


def record(name, xid, seq, prev, ctl, ops, signers, document=None, domain=DOMAIN, raw=None):
    if raw is None:
        m = {"v": VERSION, "xid": xid, "seq": seq, "control": ctl,
             "operational": sorted(ops, key=lambda o: (o["alg"].encode(), o["key"]))}
        if prev is not None:
            m["prev"] = sha256(RECORDS[prev]["unsigned"])
        if document is not None:
            m["document"] = document
        unsigned = enc(m)
    else:
        unsigned = enc(raw)
    msg = payload(unsigned, domain)
    sigs = []
    for s in signers:
        if s in ED_SECRETS:
            sigs.append({"alg": "ed25519", "sig": ed25519_sign(ED_SECRETS[s], msg)})
        else:
            PQ_REQUESTS.append((s, msg))
            sig = PQ_SIGNATURES.get((s, sha256(msg).hex()))
            if sig is not None:
                sigs.append({"alg": "ml-dsa-87", "sig": sig})
    RECORDS[name] = {"unsigned": unsigned, "sigs": sigs, "signers": list(signers), "domain": domain}
    return name


def build_records():
    X = xid_of(ED_PUBLIC["control-1"])
    doc = sha256(b"identikey native-identity-history test vector: xid document bytes")
    d1, d2 = dev("device-1"), dev("device-2")
    dp = op("p256", P256_DEVICE, "auth")
    c1, c2, c3 = control("control-1"), control("control-2"), control("control-3")

    # The plain chain: one Ed25519 control key, then a rotation.
    record("g1", X, 1, None, c1, [d1], ["control-1"])
    record("a2", X, 2, "g1", c1, [d2], ["control-1"], document=doc)
    record("a3", X, 3, "a2", c2, [d2], ["control-1", "control-2"], document=doc)
    record("a4", X, 4, "a3", c2, [d2, dp], ["control-2"], document=doc)
    record("a5", X, 5, "a4", c2, [dp], ["control-2"], document=doc)

    # Rivals.
    record("g1-rival", X, 1, None, c1, [d2], ["control-1"])
    record("b2", X, 2, "g1", c1, [dp], ["control-1"])
    record("b3", X, 3, "a2", c3, [d2], ["control-1", "control-3"], document=doc)

    # Records that are not valid successors.
    record("x3-operational-signs", X, 3, "a2", c3, [d2], ["device-2", "control-3"], document=doc)
    record("x3-no-possession", X, 3, "a2", c2, [d2], ["control-1"], document=doc)
    record("x3-self-declared", X, 3, "a2", c3, [d2], ["control-3"], document=doc)
    record("x5-control-returns", X, 5, "a4", c1, [dp], ["control-2", "control-1"], document=doc)
    record("x5-device-becomes-control", X, 5, "a4", control("device-1"), [dp],
           ["control-2", "device-1"], document=doc)
    record("x5-control-becomes-device", X, 5, "a4", c2, [dev("control-1"), dp],
           ["control-2"], document=doc)
    record("x1-wrong-xid", sha256(b"not the inception key"), 1, None, c1, [d1], ["control-1"])
    record("x1-unsigned", X, 1, None, c1, [d1], [])
    record("x2-bad-signature", X, 2, "g1", c1, [d2], ["device-1"])
    record("bad-signature-tail", X, 3, "x2-bad-signature", c2, [d2], ["control-1", "control-2"])
    record("x5-role-alias", X, 5, "a4", c2,
           [op("unknown-ed25519-alias", ED_PUBLIC["control-1"], "auth")], ["control-2"])


    # A later version, handed to by the version 2 head.
    future = {"v": 3, "xid": X, "seq": 5, "prev": sha256(RECORDS["a4"]["unsigned"]),
              "note": "a later version this reader cannot read"}
    record("h5", None, None, None, None, None, ["control-2"], domain=DOMAIN_HANDOFF, raw=future)
    record("h5-rival", None, None, None, None, None, ["control-2"], domain=DOMAIN_HANDOFF,
           raw=dict(future, note="another later version"))
    record("x5-handoff-wrong-key", None, None, None, None, None, ["control-1"],
           domain=DOMAIN_HANDOFF, raw=dict(future, note="signed by a replaced key"))
    record("x5-handoff-wrong-domain", None, None, None, None, None, ["control-2"],
           raw=dict(future, note="signed as a version 2 record"))

    # Pre-rotation: the genesis commits to control-2.
    n2 = commitment(c2)
    p_c1 = control("control-1", nxt=n2)
    record("p1", X, 1, None, p_c1, [d1], ["control-1"])
    record("p2", X, 2, "p1", p_c1, [d2], ["control-1"])
    record("p3", X, 3, "p2", c2, [d2], ["control-1", "control-2"])
    record("late2", X, 2, "g1", p_c1, [d1], ["control-1"])
    record("late3", X, 3, "late2", c2, [d2], ["control-1", "control-2"])

    record("x3-committed-handoff", None, None, None, None, None, ["control-1"],
           domain=DOMAIN_HANDOFF, raw={"v": 3, "xid": X, "seq": 3,
           "prev": sha256(RECORDS["p2"]["unsigned"]), "note": "must not bypass next"})
    record("x2-commitment-dropped", X, 2, "p1", c1, [d2], ["control-1"])
    record("bad-commitment-tail", X, 3, "x2-commitment-dropped", c2, [d2], ["control-1", "control-2"])

    record("x2-commitment-changed", X, 2, "p1", control("control-1", nxt=commitment(c3)),
           [d2], ["control-1"])
    record("x3-uncommitted-successor", X, 3, "p2", c3, [d2], ["control-1", "control-3"])

    if not PQ_PUBLIC:
        return
    # Hybrid from genesis: Ed25519 and ML-DSA-87 both sign every record.
    h1, h2c = control("control-1", "pq-control-1"), control("control-1", "pq-control-2")
    record("q1", X, 1, None, h1, [d1], ["control-1", "pq-control-1"])
    record("q2", X, 2, "q1", h1, [d2], ["control-1", "pq-control-1"])
    record("q3", X, 3, "q2", h2c, [d2], ["control-1", "pq-control-1", "pq-control-2"])
    record("x2-classical-only", X, 2, "q1", h1, [dp], ["control-1"])
    record("x3-pq-removed", X, 3, "q2", c1, [d2], ["control-1"])
    record("x3-pq-swapped-without-old", X, 3, "q2", h2c, [dp], ["control-1", "pq-control-2"])

    # Adding ML-DSA-87 to a chain that began without it.
    record("u2", X, 2, "g1", h1, [d1], ["control-1", "pq-control-1"])
    record("u3", X, 3, "u2", h1, [d2], ["control-1", "pq-control-1"])
    record("u2-rival", X, 2, "g1", h2c, [d1], ["control-1", "pq-control-2"])


def malformed_cases():
    X = xid_of(ED_PUBLIC["control-1"])
    d1, d2 = dev("device-1"), dev("device-2")
    base = {"v": 2, "xid": X, "seq": 1, "control": control("control-1"), "operational": [d1]}
    two = sorted([d1, d2], key=lambda o: o["key"])
    good = enc(base)

    def w(**kw):
        return enc(dict(base, **kw))

    identity_point = (1).to_bytes(32, "little")
    cases = [
        ("unknown-top-level-key", w(extra=1)),
        ("seq-zero", w(seq=0)),
        ("first-record-carries-prev", w(prev=bytes(32))),
        ("later-record-without-prev", w(seq=2)),
        ("xid-31-bytes", w(xid=X[:31])),
        ("control-classical-p256", w(control={"classical": {"alg": "p256", "key": P256_DEVICE}})),
        ("control-key-31-bytes", w(control={"classical": {"alg": "ed25519", "key": X[:31]}})),
        ("control-key-small-order", w(control={"classical": {"alg": "ed25519", "key": identity_point}})),
        ("control-pq-ml-dsa-65", w(control=dict(control("control-1"),
                                                pq={"alg": "ml-dsa-65", "key": bytes(1952)}))),
        ("control-pq-wrong-length", w(control=dict(control("control-1"),
                                                   pq={"alg": "ml-dsa-87", "key": bytes(1952)}))),
        ("control-threshold-field", w(control=dict(control("control-1"), threshold=1))),
        ("operational-out-of-order", w(operational=two[::-1])),
        ("operational-repeated", w(operational=[d1, d1])),
        ("privileges-out-of-order", w(operational=[dict(d1, privileges=["sign", "auth"])])),
        ("privileges-repeated", w(operational=[dict(d1, privileges=["auth", "auth"])])),
        ("operational-unknown-field", w(operational=[dict(d1, label="laptop")])),
        ("operational-window-empty", w(operational=[dict(d1, not_before=10, not_after=10)])),
        ("operational-ed25519-wrong-length", w(operational=[op("ed25519", X[:31], "auth")])),
        ("operational-p256-not-a-point", w(operational=[op("p256", b"\x04" + bytes(32), "auth")])),
        ("seventeen-operational-keys", w(operational=sorted(
            [op("x-test", bytes([i]), "auth") for i in range(17)], key=lambda o: o["key"]))),
        ("trailing-byte", good + b"\x00"),
        ("map-keys-out-of-order", b"\xa5" + b"".join(
            enc(k) + enc(base[k]) for k in ("xid", "v", "seq", "control", "operational"))),
        ("non-minimal-integer", good.replace(b"\x61v\x02", b"\x61v\x18\x02", 1)),
    ]
    out = []
    for name, data in cases:
        try:
            parse_record(data)
            verdict = "accepted"
        except Reject as r:
            verdict = "rejected:" + r.reason
        out.append({"name": name, "bytes": data.hex(), "outcome": verdict})
    overlap = w(operational=[dev("control-1")])
    try:
        parse_record(overlap)
        verdict = "accepted"
    except Reject as r:
        verdict = "rejected:" + r.reason
    out.append({"name": "control-key-listed-as-operational", "bytes": overlap.hex(), "outcome": verdict})
    tolerated = w(operational=[op("x-future-alg", b"\x01\x02\x03", "auth", "x-future-privilege")])
    parse_record(tolerated)
    out.append({"name": "unknown-operational-algorithm-and-privilege-are-carried",
                "bytes": tolerated.hex(), "outcome": "accepted"})
    return out


def scenarios():
    """(name, note, pin, steps). A step is (record, classical_sound) or a pinned run."""
    T, F = True, False
    plain = [("g1", T), ("a2", T), ("a3", T), ("a4", T)]
    out = [
        ("plain-chain", "Genesis, an operational replacement, a control rotation, an operational change.",
         None, plain + [("a5", T)]),
        ("repeat-is-not-a-rival", "The same unsigned bytes again change nothing.",
         None, plain + [("a2", T), ("a4", T)]),
        ("out-of-order-is-unlinked", "A record whose parent is not held changes nothing and can be given again.",
         None, [("g1", T), ("a3", T), ("a2", T), ("a3", T)]),
        ("operational-key-cannot-change-control", "A device key signs a control change.",
         None, [("g1", T), ("a2", T), ("x3-operational-signs", T), ("a3", T)]),
        ("incoming-key-must-sign", "The new control key did not sign.",
         None, [("g1", T), ("a2", T), ("x3-no-possession", T)]),
        ("successor-cannot-declare-itself", "Only the key the record names signed it.",
         None, [("g1", T), ("a2", T), ("x3-self-declared", T)]),
        ("replaced-control-key-does-not-return", "A control key the chain replaced is named again.",
         None, plain + [("x5-control-returns", T)]),
        ("device-key-does-not-become-control", "A key the chain listed as operational is named as control.",
         None, plain + [("x5-device-becomes-control", T)]),
        ("control-key-does-not-become-device", "A replaced control key is listed as operational.",
         None, plain + [("x5-control-becomes-device", T)]),
        ("genesis-must-match-xid", "The XID is not the hash of the genesis control key.",
         None, [("x1-wrong-xid", T), ("x1-unsigned", T)]),

        ("rival-at-head-first-order", "Two valid successors of one record, a2 first.",
         None, [("g1", T), ("a2", T), ("b2", T)]),
        ("rival-at-head-second-order", "The same two, b2 first. The end state names the same fork.",
         None, [("g1", T), ("b2", T), ("a2", T)]),
        ("rival-below-head-by-replaced-key", "control-1 was replaced at 3. Its rival at 2 still counts.",
         None, plain + [("b2", T)]),
        ("rival-rotation-first-order", "Two rotations away from control-1, the owner's first.",
         None, [("g1", T), ("a2", T), ("a3", T), ("b3", T)]),
        ("rival-rotation-second-order", "The other rotation first.",
         None, [("g1", T), ("a2", T), ("b3", T), ("a3", T)]),
        ("rival-rotation-after-head-moved", "The other rotation arrives after the head moved past it.",
         None, plain + [("b3", T)]),
        ("rival-genesis", "A second genesis signed by the inception key.",
         None, plain + [("g1-rival", T)]),
        ("nothing-restores-a-conflict", "After a conflict the chain does not grow, and more rivals are kept.",
         None, [("g1", T), ("a2", T), ("b2", T), ("a3", T), ("g1-rival", T), ("b2", T)]),
        ("first-contact-sees-one-branch", "With no record, a verifier given only the rival branch accepts it.",
         None, [("g1", T), ("b2", T)]),
        ("stale-verifier-then-both", "A verifier stopped at 2 is given the rival rotation, then the chain.",
         None, [("g1", T), ("a2", T), ("b3", T), ("a3", T), ("a4", T)]),

        ("handoff-to-a-later-version", "The head's control key hands the chain to a version this reader lacks.",
         None, plain + [("h5", T), ("a5", T)]),
        ("handoff-needs-the-head-control-key", "A handoff signed by a replaced key, and one signed as a v2 record.",
         None, plain + [("x5-handoff-wrong-key", T), ("x5-handoff-wrong-domain", T), ("a5", T)]),
        ("two-handoffs", "Two different handoffs at one sequence.",
         None, plain + [("h5", T), ("h5-rival", T)]),

        ("commitment-added-late-first-contact", "Unseen late commitment does not constrain the branch omitting it.",
         None, [("g1", T), ("a2", T), ("b3", T)]),
        ("commitment-added-late-holder", "Holder detects a fork at the committing record.",
         None, [("g1", T), ("late2", T), ("late3", T), ("a2", T)]),
        ("second-genesis-omits-commitment-first-contact", "Second genesis without next can authorize uncommitted rotation at first contact.",
         None, [("g1", T), ("a2", T), ("b3", T)]),
        ("second-genesis-omits-commitment-holder", "Holder of committed genesis reports conflict on another genesis.",
         None, [("p1", T), ("p2", T), ("p3", T), ("g1", T)]),
        ("role-separation-ignores-algorithm-label", "Unknown operational label cannot disguise retired control bytes.",
         None, plain + [("x5-role-alias", T)]),
        ("pin-installation-over-stored-state", "Matching/lower/wrong/above pins cannot rewrite an existing verifier.",
         None, [("g1", T), ("a2", T), ({"pin_record": "a2"}, T),
                ({"pin_record": "g1"}, T), ({"pin_record": "b2"}, T), ({"pin_record": "a3"}, T)]),
        ("pin-installation-over-conflict", "A pin cannot clear stored conflict evidence.",
         None, [("g1", T), ("a2", T), ("b2", T), ({"pin_record": "a2"}, T)]),
        ("pin-installation-over-superseded", "A pin cannot reset a handoff.",
         None, plain + [("h5", T), ({"pin_record": "a4"}, T)]),
        ("pin-installation-empty-and-immutable", "An empty verifier accepts a pin, repeats are idempotent, replacements fail.",
         None, [({"pin_record": "a2"}, T), ({"pin_record": "a2"}, T), ({"pin_record": "b2"}, T)]),
        ("pinned-bad-signature-is-atomic", "A matching final pin cannot make a bad intermediate signature admit a prefix.",
         ("bad-signature-tail",), [(["g1", "x2-bad-signature", "bad-signature-tail"], F)]),
        ("pinned-bad-commitment-is-atomic", "A matching final pin cannot make a commitment violation admit a prefix.",
         ("bad-commitment-tail",), [(["p1", "x2-commitment-dropped", "bad-commitment-tail"], F)]),
        ("pre-rotation-chain", "The genesis commits to control-2. An operational change carries it. Then the rotation.",
         None, [("p1", T), ("p2", T), ("p3", T)]),
        ("commitment-cannot-be-dropped", "The current key alone removes or changes the commitment.",
         None, [("p1", T), ("x2-commitment-dropped", T), ("x2-commitment-changed", T), ("p2", T)]),
        ("uncommitted-successor-is-not-a-rival", "A rotation to a key the commitment does not name is invalid, so it is not evidence.",
         None, [("p1", T), ("p2", T), ("x3-uncommitted-successor", T), ("p3", T), ("x3-uncommitted-successor", T)]),

        ("handoff-cannot-bypass-commitment", "Current control cannot hand off around next, in either arrival order.",
         None, [("p1", T), ("p2", T), ("x3-committed-handoff", T), ("p3", T), ("x3-committed-handoff", T)]),

        ("classical-unsound-first-contact", "No record and no pin: nothing a classical key signed is accepted.",
         None, [("g1", F)]),
        ("classical-unsound-stored-chain", "A chain accepted earlier stays stored. It gives no authority, grows no further, and a rival is not evidence.",
         None, plain + [("a5", F), ("b2", F)]),
    ]
    if PQ_PUBLIC:
        out += [
            ("hybrid-chain", "ML-DSA-87 from genesis, then an ML-DSA-87 rotation.",
             None, [("q1", T), ("q2", T), ("q3", T)]),
            ("hybrid-needs-both-signatures", "The Ed25519 key alone cannot extend a hybrid chain.",
             None, [("q1", T), ("x2-classical-only", T), ("q2", T)]),
            ("pq-is-never-removed", "A successor without ML-DSA-87, and an ML-DSA-87 swap the old key did not sign.",
             None, [("q1", T), ("q2", T), ("x3-pq-removed", T), ("x3-pq-swapped-without-old", T)]),
            ("pq-added-later", "A chain that began with Ed25519 adds ML-DSA-87 while classical signatures are sound.",
             None, [("g1", T), ("u2", T), ("u3", T)]),
            ("pq-added-later-rival-orders", "Two different additions at one sequence, while sound.",
             None, [("g1", T), ("u2-rival", T), ("u2", T)]),
            ("pq-chain-outlives-classical", "After the addition was accepted, later records need no sound classical signature. A late rival of the addition is not evidence.",
             None, [("g1", T), ("u2", T), ("u3", F), ("u2-rival", F)]),
            ("pq-addition-too-late", "The addition arrives after classical signatures stopped being sound.",
             None, [("g1", T), ("u2", F)]),
            ("hybrid-genesis-unsound-first-contact", "An Ed25519-derived XID cannot be bootstrapped without a pin, even with ML-DSA-87 at genesis.",
             None, [("q1", F)]),
            ("pinned-bootstrap", "A caller-supplied pin at the addition lets a new verifier accept the run that ends there.",
             ("u2",), [(["g1", "u2"], F), ("u3", F)]),
            ("pending-pin-rejects-prefix", "A pending checkpoint exposes no prefix authority, even while classical signatures are sound.",
             ("u2",), [("g1", T)]),
            ("pinned-invalid-middle-is-atomic", "Invalid intermediate record with the correct final pin leaves no prefix.",
             ("u3",), [(["g1", "x2-classical-only", "u3"], F)]),
            ("pinned-bootstrap-wrong-run", "A run that ends at another record is refused whole.",
             ("u2",), [(["g1", "u2-rival"], F), ("g1", F)]),
        ]
    return out


def run_scenarios():
    out = []
    for name, note, pin, steps in scenarios():
        pin_value = None
        if pin:
            u = RECORDS[pin[0]]["unsigned"]
            pin_value = (dec(u)["seq"], sha256(u))
        state = State(pin_value)
        log, sound = [], True
        for what, sound in steps:
            if isinstance(what, dict):
                u = RECORDS[what["pin_record"]]["unsigned"]
                outcome = install_pin(state, (dec(u)["seq"], sha256(u)))
                log.append({"install_pin": what["pin_record"], "outcome": outcome})
            elif isinstance(what, list):
                run = [(RECORDS[r]["unsigned"], RECORDS[r]["sigs"]) for r in what]
                outcome = observe_pinned_run(state, run, sound)
                log.append({"run": what, "classical_sound": sound, "outcome": outcome})
            else:
                r = RECORDS[what]
                outcome = observe(state, r["unsigned"], r["sigs"], sound)
                log.append({"record": what, "classical_sound": sound, "outcome": outcome})
        entry = {"name": name, "note": note, "steps": log, "final": state.summary(sound)}
        if pin_value:
            entry["pin"] = {"seq": pin_value[0], "digest": pin_value[1].hex()}
        out.append(entry)
    return out


def self_checks():
    # RFC 8032 section 7.1 test 1.
    pk = ed25519_public(RFC8032_1)
    assert pk.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = ed25519_sign(RFC8032_1, b"")
    assert sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed25519_verify(pk, b"", sig) and not ed25519_verify(pk, b"x", sig)
    assert not ed25519_key_ok((1).to_bytes(32, "little"))
    # BLAKE3 of the empty input.
    assert blake3_one_block(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert p256_key_ok(P256_DEVICE)
    # Canonical order of the record's top-level keys.
    keys = sorted(enc(k) for k in ("v", "xid", "seq", "prev", "control", "operational", "document"))
    assert [dec(k) for k in keys] == ["v", "seq", "xid", "prev", "control", "document", "operational"]
    # Values the crosscheck tool printed from bc-components, blake3 and fips204.
    if os.path.exists(PQ_KEYS):
        want = dict(l.strip().split("=", 1) for l in open(PQ_KEYS) if "=" in l)
        assert want["ed25519.public"] == pk.hex()
        assert want["ed25519.bc_tagged_cbor"] == (XID_PREFIX + pk).hex()
        assert want["ed25519.bc_xid"] == xid_of(pk).hex()
        assert want["ed25519.document_xid"] == xid_of(pk).hex()
        assert want["ed25519.wallet_fingerprint_blake3_raw"] == blake3_one_block(pk).hex()
        auth_map = enc({"alg": "ed25519", "key": pk})
        assert want["ed25519.auth_map_cbor"] == auth_map.hex()
        assert want["ed25519.auth_fingerprint_blake3_map"] == blake3_one_block(auth_map).hex()
        for label, key in PQ_PUBLIC.items():
            assert len(key) == ML_DSA_87_PK_LEN
            assert want[label + ".public_sha256"] == sha256(key).hex()
            assert want[label + ".seed"] == seed(label).hex()


def build():
    self_checks()
    build_records()
    pk = ED_PUBLIC["control-1"]
    auth_map = enc({"alg": "ed25519", "key": pk})
    g1 = RECORDS["g1"]
    doc = {
        "about": "State chain version 2 vectors for change add-native-identity-authority. "
                 "Generated by gen_vectors.py; do not edit. Every key is a test key.",
        "constants": {
            "version": VERSION,
            "domain": DOMAIN,
            "handoff_domain": DOMAIN_HANDOFF,
            "next_domain": DOMAIN_NEXT,
            "xid_preimage_prefix": XID_PREFIX.hex(),
        },
        "keys": dict(
            {l: {"alg": "ed25519", "secret": ED_SECRETS[l].hex(), "public": ED_PUBLIC[l].hex()}
             for l in ED_SECRETS},
            **{"device-p256": {"alg": "p256", "public": P256_DEVICE.hex()}},
            **{l: {"alg": "ml-dsa-87", "keygen_seed": seed(l).hex(),
                   "public_sha256": sha256(k).hex(), "public": "see crosscheck-expected.txt"}
               for l, k in PQ_PUBLIC.items()}),
        "identifiers": {
            "note": "Four hashes of control-1. Only `xid` is the identity.",
            "ed25519_public": pk.hex(),
            "xid_preimage": (XID_PREFIX + pk).hex(),
            "xid": xid_of(pk).hex(),
            "wallet_fingerprint": blake3_one_block(pk).hex(),
            "auth_fingerprint_preimage": auth_map.hex(),
            "auth_fingerprint": blake3_one_block(auth_map).hex(),
            "sha256_of_auth_map_not_an_xid": sha256(auth_map).hex(),
        },
        "worked_example": {
            "record": "g1",
            "unsigned": g1["unsigned"].hex(),
            "digest": sha256(g1["unsigned"]).hex(),
            "signing_payload": payload(g1["unsigned"]).hex(),
            "signed_record": enc({"record": g1["unsigned"], "sigs": g1["sigs"]}).hex(),
            "checkpoint": enc({"xid": xid_of(pk), "seq": 1, "digest": sha256(g1["unsigned"])}).hex(),
        },
        "commitments": {
            "control-2": {"preimage": enc([DOMAIN_NEXT, keyset(control("control-2"))]).hex(),
                          "next": commitment(control("control-2")).hex()},
        },
        "records": {},
        "malformed": malformed_cases(),
        "scenarios": run_scenarios(),
    }
    if PQ_PUBLIC:
        hybrid = control("control-1", "pq-control-2")
        doc["commitments"]["control-1+pq-control-2"] = {
            "preimage_length": len(enc([DOMAIN_NEXT, keyset(hybrid)])),
            "next": commitment(hybrid).hex()}
    for name, r in RECORDS.items():
        big = len(r["unsigned"]) > 1024
        entry = {
            "digest": sha256(r["unsigned"]).hex(),
            "length": len(r["unsigned"]),
            "domain": r["domain"],
            "signers": r["signers"],
            "signatures": [
                {"alg": s["alg"], "sig": s["sig"].hex()} if s["alg"] == "ed25519"
                else {"alg": s["alg"], "sig_sha256": sha256(s["sig"]).hex(),
                      "sig": "see pq-signatures.txt"}
                for s in r["sigs"]],
        }
        if big:
            entry["unsigned_note"] = ("holds an ML-DSA-87 key; rebuild with gen_vectors.py, "
                                      "the digest above pins the bytes")
        else:
            entry["unsigned"] = r["unsigned"].hex()
        doc["records"][name] = entry
    return json.dumps(doc, indent=1) + "\n"


def main():
    if "--pq-requests" in sys.argv:
        self_checks()
        build_records()
        seen = set()
        for label, msg in PQ_REQUESTS:
            if (label, msg) not in seen:
                seen.add((label, msg))
                print(label, msg.hex())
        return 0
    text = build()
    missing = [(l, sha256(m).hex()) for l, m in PQ_REQUESTS
               if (l, sha256(m).hex()) not in PQ_SIGNATURES]
    if missing:
        print("missing ML-DSA-87 signatures; run crosscheck `sign` (see README.md):", file=sys.stderr)
        for l, h in missing:
            print("  ", l, h, file=sys.stderr)
        return 2
    if "--check" in sys.argv:
        if not os.path.exists(OUT) or open(OUT).read() != text:
            print("native-identity-v2.json differs from what the rules here produce", file=sys.stderr)
            return 1
        print("ok:", len(json.loads(text)["scenarios"]), "scenarios,",
              len(json.loads(text)["records"]), "records")
        return 0
    open(OUT, "w").write(text)
    print("wrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
