"""Minimal TLS ClientHello builder and Client/ServerHello parser (stdlib only).

A probe stops after ServerHello / HelloRetryRequest: the key-exchange group is
already decided there and is sent in clear text, so no cryptography is needed.
"""
import os, socket, struct

GROUPS = {"P-256": 0x17, "P-384": 0x18, "P-521": 0x19, "X25519": 0x1D, "X448": 0x1E,
          "ffdhe2048": 0x100, "ffdhe3072": 0x101,
          "MLKEM512": 0x200, "MLKEM768": 0x201, "MLKEM1024": 0x202,
          "P256MLKEM768": 0x11EB, "X25519MLKEM768": 0x11EC, "P384MLKEM1024": 0x11ED,
          "X25519Kyber768Draft00": 0x6399}
NAMES = {v: k for k, v in GROUPS.items()}
# The Kyber draft codepoint is obsolete; it is post-quantum but never interoperates today.
PQ = frozenset(g for g in GROUPS if "MLKEM" in g or "Kyber" in g)
HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

_P256 = bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                      "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
_P384 = bytes.fromhex("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
                      "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
_P521 = bytes.fromhex("04"
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650")


def _share(group):
    """A syntactically valid public value. Nobody ever uses the resulting secret."""
    x = os.urandom(32)
    return {"X25519": lambda: x, "X448": lambda: os.urandom(56),
            "P-256": lambda: _P256, "P-384": lambda: _P384, "P-521": lambda: _P521,
            # all-zero ML-KEM coefficients pass the FIPS 203 modulus check
            "MLKEM512": lambda: bytes(768) + x, "MLKEM768": lambda: bytes(1152) + x,
            "MLKEM1024": lambda: bytes(1536) + x,
            "X25519MLKEM768": lambda: bytes(1152) + x + os.urandom(32),
            "P256MLKEM768": lambda: _P256 + bytes(1152) + x,
            "P384MLKEM1024": lambda: _P384 + bytes(1536) + x,
            "ffdhe2048": lambda: bytes(255) + b"\x04", "ffdhe3072": lambda: bytes(383) + b"\x04",
            "X25519Kyber768Draft00": lambda: os.urandom(32) + bytes(1152) + x}[group]()


def code(g):
    return GROUPS[g] if g in GROUPS else int(g, 16)


def _v16(b): return struct.pack("!H", len(b)) + b
def _ext(t, b): return struct.pack("!H", t) + _v16(b)


def client_hello(shares, groups, sni=None, tls13=True, tls12=True):
    suites = (b"\x13\x01\x13\x02\x13\x03" if tls13 else b"")
    if tls12:
        suites += bytes.fromhex("c02bc02fc02cc030cca9cca8c009c013c00ac014009c009d002f0035")
    e = b""
    if sni:
        h = sni.encode()
        e += _ext(0, _v16(b"\x00" + _v16(h)))
    e += _ext(23, b"") + _ext(0xFF01, b"\x00") + _ext(11, b"\x01\x00")
    e += _ext(10, _v16(b"".join(struct.pack("!H", code(g)) for g in groups)))
    e += _ext(13, _v16(bytes.fromhex("040308040401050308050501080606010603080708080201")))
    if tls13:
        vs = b"\x03\x04" + (b"\x03\x03" if tls12 else b"")
        e += _ext(43, bytes([len(vs)]) + vs) + _ext(45, b"\x01\x01")
        e += _ext(51, _v16(b"".join(struct.pack("!H", code(g)) + _v16(_share(g)) for g in shares)))
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + _v16(suites) + b"\x01\x00" + _v16(e)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _v16(hs)


def _recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("closed")
        b += c
    return b


def read_handshake(s):
    """Return (type, body) of the first handshake message, or ('alert', code)."""
    buf = b""
    while True:
        t, _, n = struct.unpack("!BHH", _recvn(s, 5))
        p = _recvn(s, n)
        if t == 21:
            return "alert", p[1]
        if t != 22:
            raise ValueError("not TLS (record type %d)" % t)
        buf += p
        if len(buf) >= 4:
            m = int.from_bytes(buf[1:4], "big")
            if len(buf) >= 4 + m:
                return buf[0], buf[4:4 + m]


def _exts(b):
    out, i = [], 0
    while i < len(b):
        t, n = struct.unpack_from("!HH", b, i)
        out.append((t, b[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def parse_server_hello(b):
    i = 35 + b[34]
    i += 3
    ex = dict(_exts(b[i + 2:])) if len(b) > i else {}
    hrr = b[2:34] == HRR
    if 43 not in ex:
        return {"version": "1.2", "group": None, "hrr": False}
    g = struct.unpack("!H", ex[51][:2])[0] if 51 in ex else None
    return {"version": "1.3", "group": NAMES.get(g, hex(g) if g else None), "hrr": hrr}


def parse_client_hello(b):
    i = 35 + b[34]
    i += 2 + struct.unpack_from("!H", b, i)[0]
    i += 1 + b[i]
    ex = dict(_exts(b[i + 2:])) if len(b) > i else {}
    grease = lambda g: (g & 0x0F0F) == 0x0A0A and g >> 8 == g & 255
    nm = lambda g: NAMES.get(g, hex(g))
    gl = ex.get(10, b"\0\0")[2:]
    groups = [g for (g,) in struct.iter_unpack("!H", gl)]
    shares, ks, j = [], ex.get(51, b"\0\0")[2:], 0
    while j < len(ks):
        g, n = struct.unpack_from("!HH", ks, j)
        shares.append(g)
        j += 4 + n
    vs = ex.get(43, b"\0")[1:]
    return {"shares": [nm(g) for g in shares if not grease(g)],
            "groups": [nm(g) for g in groups if not grease(g)],
            "tls13": b"\x03\x04" in [vs[k:k + 2] for k in range(0, len(vs), 2)],
            "tls12": 43 not in ex or b"\x03\x03" in [vs[k:k + 2] for k in range(0, len(vs), 2)]}


def probe(addr, client, sni=None, timeout=5):
    """One live probe. Returns dict with outcome 'pq' | 'classical' | 'fail'."""
    try:
        with socket.create_connection(addr, timeout=timeout) as s:
            s.sendall(client_hello(client["shares"], client["groups"], sni,
                                   client.get("tls13", True), client.get("tls12", True)))
            t, b = read_handshake(s)
    except (OSError, EOFError) as ex:
        return {"outcome": "fail", "error": type(ex).__name__}
    if t == "alert":
        return {"outcome": "fail", "error": "alert %d" % b}
    r = parse_server_hello(b)
    r["outcome"] = "pq" if r["group"] in PQ else "classical"
    return r
