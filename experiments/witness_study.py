"""Exact minimum probe sets for several client populations and edit models."""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from qryptex import model, clients, wire
from qryptex.witness import *
U3 = ["X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024", "X25519", "P-256", "P-384"]
U1 = ["X25519MLKEM768", "X25519", "P-256", "P-384"]
POP = {"default clients": clients.default(), "default + configured": clients.everyone()}
out = []
for un, U in (("one hybrid", U1), ("three hybrids", U3)):
    L = list(model.config_space(U)); S = [(t, p, v) for t in L for p in (False, True) for v in (True, False)]
    for pn, C in POP.items():
        names = list(C); vec = {}
        for s in S: vec[s] = sum(1 << i for i, c in enumerate(names) if model.outcome(s, C[c]) == "pq")
        V = set(vec.values())
        anyp = {(a, b) for a in V for b in V}
        atom = {(vec[s], vec[e]) for s in S for e in model.edits(s, U) if e in vec}
        classes = {}
        cols = {}
        order = sorted(V)
        for i, c in enumerate(names): cols.setdefault(tuple(v >> i & 1 for v in order), []).append(c)
        for en, P in (("any edit", anyp), ("single atomic edit", atom)):
            F = losses(P); M = minimum_hitting_sets(F, len(names))
            assert all(sound(m, P) for m in M)
            if en == "any edit":
                assert all(is_monotone_closure(m, V) for m in M)
                k = bin(M[0]).count("1")
                # independent lower-bound check through the theorem, not through loss sets
                if k > 1: assert not any(is_monotone_closure(sum(1 << i for i in c), V) for c in itertools.combinations(range(len(names)), k - 1))
            r = {"universe": un, "population": pn, "edits": en, "configs": len(S), "clients": len(names),
                 "behaviour_classes": [v for k, v in cols.items() if any(k)], "never_pq": [c for k, v in cols.items() if not any(k) for c in v],
                 "distinct_vectors": len(V), "minimum_size": bin(M[0]).count("1"), "solutions": len(M),
                 "example": [names[i] for i in range(len(names)) if M[0] >> i & 1],
                 "single_client_sound": [names[i] for i in range(len(names)) if sound(1 << i, P)]}
            out.append(r)
            print(json.dumps({k: v for k, v in r.items() if k != "never_pq"}, indent=None)); print()
json.dump(out, open(wire.__file__.rsplit("/", 2)[0] + "/qryptex/data/witness_study.json", "w"), indent=1)
