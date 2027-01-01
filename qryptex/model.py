"""Executable model of TLS 1.3 group selection in OpenSSL >= 3.5 servers.

Mirrors tls_parse_ctos_key_share() in ssl/statem/extensions_srvr.c. Validated against
live nginx by experiments/validate_model.py.
"""
import itertools
from .wire import GROUPS, PQ

DEFAULT = "X25519MLKEM768/X25519:P-256/X448:P-384:P-521/ffdhe2048:ffdhe3072"
ALIAS = {a.lower(): g for g, al in {
    "P-256": ["P-256", "prime256v1", "secp256r1"], "P-384": ["P-384", "secp384r1"],
    "P-521": ["P-521", "secp521r1"], "P256MLKEM768": ["SecP256r1MLKEM768"],
    "P384MLKEM1024": ["SecP384r1MLKEM1024"]}.items() for a in al}
ALIAS.update({g.lower(): g for g in GROUPS if g not in ("P256MLKEM768", "P384MLKEM1024")})
OPENSSL_NAME = {"P256MLKEM768": "SecP256r1MLKEM768", "P384MLKEM1024": "SecP384r1MLKEM1024"}


def parse_groups(text):
    """OpenSSL group-list string -> tuple of tuples. Raises ValueError as OpenSSL would reject."""
    if text in ("auto", "", None):
        text = DEFAULT
    out, seen = [], set()
    for part in text.split("/"):
        tup = []
        for tok in part.split(":"):
            opt = "?" in tok[:2]
            name = tok.lstrip("?*")
            if name.upper() == "DEFAULT":
                raise ValueError("DEFAULT inside a list is not modelled")
            if name.startswith("-"):
                raise ValueError("removal is not modelled")
            g = ALIAS.get(name.lower())
            if g is None:
                if opt:
                    continue
                raise ValueError("unknown group %r" % name)
            if g in seen:
                continue
            seen.add(g)
            tup.append(g)
        if tup:
            out.append(tuple(tup))
    if not out:
        raise ValueError("empty list")
    return tuple(out)


def render_groups(tuples):
    return "/".join(":".join(OPENSSL_NAME.get(g, g) for g in t) for t in tuples)


def _first(prio, cand):
    return next((g for g in prio if g in cand), None)


def select(tuples, server_pref, client):
    """Return (group, hrr) for TLS 1.3, or (None, False) when nothing is shared."""
    for t in tuples:
        for offered, hrr in ((client["shares"], False), (client["groups"], True)):
            g = _first(t, offered) if server_pref else _first(offered, t)
            if g:
                return g, hrr
    return None, False


# Go's crypto/tls, used by Caddy and Traefik. The order of a configured list is ignored: a post-quantum group both sides know
# always wins, even at the cost of a retry. Read from handshake_server_tls13.go (Go 1.27), checked by experiments/validate_go.py.
GO_ORDER = ("X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024", "MLKEM1024", "P-384", "P-521", "X25519", "P-256")
GO_DEFAULT = frozenset(GO_ORDER) - {"MLKEM1024"}


def select_go(groups, client):
    both = [g for g in GO_ORDER if g in groups and g in client["groups"]]
    both.sort(key=lambda g: (g not in PQ, g not in client["shares"]))
    return (both[0], both[0] not in client["shares"]) if both else (None, False)


def outcome(server, client):
    """server = (tuples, server_pref, tls13) for OpenSSL, or (set of groups, "go", tls13) for a server written in Go."""
    tuples, pref, tls13 = server
    if pref == "go":
        if tls13 and client.get("tls13", True):
            g, _ = select_go(tuples, client)
            return "fail" if g is None else "pq" if g in PQ else "classical"
        return "classical" if client.get("tls12", True) and (set(tuples) - PQ) & set(client["groups"]) else "fail"
    if not (tls13 and client.get("tls13", True)):
        return "classical" if client.get("tls12", True) else "fail"
    g, _ = select(tuples, pref, client)
    if g is None:
        return "fail"  # OpenSSL does not fall back to TLS 1.2 once 1.3 is negotiated
    return "pq" if g in PQ else "classical"


def config_space(universe, max_len=None):
    """Every ordered group list over `universe`, with every way to cut it into tuples."""
    for k in range(1, (max_len or len(universe)) + 1):
        for perm in itertools.permutations(universe, k):
            for cuts in range(1 << (k - 1)):
                out, cur = [], [perm[0]]
                for i in range(1, k):
                    if cuts >> (i - 1) & 1:
                        out.append(tuple(cur)); cur = []
                    cur.append(perm[i])
                out.append(tuple(cur))
                yield tuple(out)


def edits(server, universe):
    """All configurations one atomic edit away."""
    tuples, pref, tls13 = server
    yield tuples, not pref, tls13
    yield tuples, pref, not tls13
    flat = [g for t in tuples for g in t]
    cut, n = set(), 0
    for t in tuples[:-1]:
        n += len(t); cut.add(n)
    def build(fl, ct):
        b = [0] + sorted(c for c in ct if 0 < c < len(fl)) + [len(fl)]
        return tuple(tuple(fl[i:j]) for i, j in zip(b, b[1:])), pref, tls13
    for c in range(1, len(flat)):                       # merge or split a tuple
        yield build(flat, cut ^ {c})
    if len(flat) > 1:
        for i in range(len(flat)):                      # delete a group
            yield build(flat[:i] + flat[i + 1:], {c - (c > i) for c in cut})
        for i in range(len(flat) - 1):                  # swap neighbours
            f = list(flat); f[i], f[i + 1] = f[i + 1], f[i]
            yield build(f, cut)
    for g in universe:                                  # insert a group into a tuple
        if g not in flat:
            for i in range(len(flat) + 1):
                yield build(flat[:i] + [g] + flat[i:], {c + (c > i) for c in cut})
                if i in cut:
                    yield build(flat[:i] + [g] + flat[i:], {c + (c >= i) for c in cut})
