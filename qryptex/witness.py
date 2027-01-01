"""Exact minimum sound probe sets.

Theorem. Let V be the set of PQ-outcome vectors a configuration space can produce. A probe set T
flags every change that costs some client post-quantum protection iff v|T <= w|T implies v <= w
for all v, w in V, i.e. iff every unprobed client is a monotone Boolean function of the probed ones.
"""
import itertools


def losses(pairs):
    """Distinct non-empty loss sets (bitmasks), reduced to the inclusion-minimal ones."""
    fam = {v & ~w for v, w in pairs} - {0}
    out = []
    for d in sorted(fam, key=lambda x: bin(x).count("1")):
        if not any(m & d == m for m in out):
            out.append(d)
    return out


def minimum_hitting_sets(fam, n):
    """All minimum-size sets that meet every loss set (exhaustive by size, so provably minimum)."""
    must = [d for d in fam if d & (d - 1) == 0]
    base = 0
    for d in must:
        base |= d
    rest = [d for d in fam if not d & base]
    free = [i for i in range(n) if any(d >> i & 1 for d in rest)]
    for k in range(len(free) + 1):
        sols = [base | sum(1 << i for i in c) for c in itertools.combinations(free, k)
                if all(d & (base | sum(1 << i for i in c)) for d in rest)]
        if sols:
            return sols
    return []


def sound(T, pairs):
    return all(v & ~w == 0 or v & ~w & T for v, w in pairs)


def is_monotone_closure(T, vectors):
    """Order-embedding side of the theorem, computed independently of loss sets."""
    return all((v & T) & ~(w & T) or not (v & ~w) for v in vectors for w in vectors)
