"""Score probe sets taken from published work, and every single client, as regression gates.

The cited papers built these probes to label servers or scanners, not to gate edits; this asks how they would do if reused.
"""
import json, os, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import clients, model
H, X, P = "X25519MLKEM768", "X25519", "P-256"
c = lambda g, s, **k: dict(groups=g, shares=s, **k)
SETS = {"arXiv 2612.10319 (C1-C4, R)": [c([H, X], [H, X]), c([X, H], [X, H]), c([X, H], [X]), c([H, X], [X]), c([H], [H], tls12=False)],
        "arXiv 2612.05462 (P1-P3)": [c([H, X, P], [H, X]), c([H], [H]), c([H, X], [X])]}
UN = {"one hybrid": [H, X, P, "P-384"], "three hybrids": [H, "P256MLKEM768", "P384MLKEM1024", X, P, "P-384"]}
out = []
for un, U in UN.items():
    S = [(t, p, v) for t in model.config_space(U) for p in (False, True) for v in (True, False)]; keep = set(S)
    for pn, C in (("default clients", clients.default()), ("default + configured", clients.everyone())):
        sets = dict(SETS); sets.update({"only " + k: [v] for k, v in C.items()})
        for w in ("witness", "witness-all"): sets[w] = [clients.everyone()[k] for k in clients.witness(w)]
        uniq = {json.dumps(x, sort_keys=True): x for x in list(C.values()) + [q for v in sets.values() for q in v]}; ids = {k: i for i, k in enumerate(uniq)}
        bit = lambda x: 1 << ids[json.dumps(x, sort_keys=True)]
        pop = sum({bit(x) for x in C.values()}); ms = {k: sum({bit(x) for x in v}) for k, v in sets.items()}
        pq = list(uniq.values()); vec = {s: sum(1 << i for i, x in enumerate(pq) if model.outcome(s, x) == "pq") for s in S}
        from collections import Counter
        E = Counter((vec[s] & ~vec[e]) for s in S for e in set(model.edits(s, U)) if e in keep)
        loss = sum(n for d, n in E.items() if d & pop)
        for k, m in ms.items():
            miss = sum(n for d, n in E.items() if d & pop and not d & m); fa = sum(n for d, n in E.items() if d & m and not d & pop)
            out.append({"universe": un, "population": pn, "set": k, "probes": bin(m).count("1"), "edits": sum(E.values()), "loss_edits": loss, "missed": miss, "missed_share": round(miss / loss, 4), "false_alarms": fa})
json.dump(out, open(R + "/data/published_sets.json", "w"), indent=1)
for r in out: 
    if r["population"] == "default clients" or "only" not in r["set"]: print(r["universe"], "|", r["population"], "|", r["set"], "|", r["probes"], "probes | loss edits", r["loss_edits"], "missed", r["missed"], r["missed_share"], "false", r["false_alarms"])
