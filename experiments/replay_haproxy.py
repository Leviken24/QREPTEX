"""Replay mined HAProxy edits live and score cheaper checks (rules in PROTOCOL.md)."""
import collections, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import clients, guard, haproxy, view, wire
from qryptex.nginx import make_cert
BIN = os.environ.get("QRYPTEX_HAPROXY", "/home/user/src/haproxy/haproxy"); C = clients.everyone(); DEF = list(clients.default())
PQC = [c for c in C if any(g in wire.PQ for g in C[c]["groups"])]; W = clients.witness("witness-all")
cd = tempfile.mkdtemp(); make_cert(cd); open(cd + "/all.pem", "w").write(open(cd + "/c.pem").read() + open(cd + "/k.pem").read())
def accepts(k):
    f = tempfile.mktemp(dir=cd)
    with open(f, "w") as h:
        h.write("defaults\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n")
        for i, b in enumerate(haproxy._unique(json.loads(k))):
            h.write("frontend f%d\n  bind 127.0.0.1:%d ssl crt %s/all.pem %s\n" % (i, 20000 + i, cd, " ".join(a if v is True else "%s %s" % (a, v) for a, v in b["opts"].items())))
    r = subprocess.run([BIN, "-c", "-f", f], capture_output=True, text=True); os.unlink(f); return k, r.returncode == 0, r.stderr[-300:]
def norm(v):   # mined views keep file order, which decides between force-* and ssl-*-ver
    return [{"port": b["port"], "opts": haproxy._opts(" ".join(k if x is True else "%s %s" % (k, x) for k, x in b["opts"].items()).split())} for b in v]
out = {}; rows_all = {}
for kind in ("haproxy-group", "haproxy-general"):
    rows = [json.loads(l) for l in open(R + "/data/%s-mined.jsonl" % kind)]; skip = collections.Counter(); err = collections.Counter(); E = {}
    for r in rows:
        skip.update(r["skip"]); err[r.get("error", "ok")] += 1
        for e in r["edits"]:
            e["before"], e["after"] = norm(e["before"]), norm(e["after"])
            if view.key(e["before"]) != view.key(e["after"]): E.setdefault((view.key(e["before"]), view.key(e["after"])), []).append({**e, "repo": r["repo"]})
    V = sorted({k for p in E for k in p})
    with ThreadPoolExecutor(4) as ex: acc = list(ex.map(accepts, V))
    ok = [k for k, a, _ in acc if a]; M = {}
    for i in range(0, len(ok), 200):
        batch = ok[i:i + 200]; merged = [{"port": "%d|%s" % (j, b["port"]), "opts": b["opts"]} for j, k in enumerate(batch) for b in haproxy._unique(json.loads(k))]
        for ((p, _), c), v in haproxy.measure_view(merged, C, BIN).items():
            j, q = p.split("|", 1); M.setdefault(batch[int(j)], {})[((q, None), c)] = v
    agree = bad = 0
    for k in M:
        try: P = haproxy.predict(json.loads(k), C)
        except ValueError: continue
        for t, v in M[k].items(): agree += 1; bad += (v["outcome"] == "pq") != (P[t] == "pq")
    res = []
    for (a, b), es in E.items():
        if a not in M or b not in M: continue
        if not {t for t, _ in M[a]} & {t for t, _ in M[b]}: continue
        d = guard.compare(M[a], M[b]); lost = {r["client"] for r in d["lost"]}
        try: st = {r["client"] for r in guard.compare(*({k: {"outcome": v} for k, v in haproxy.predict(json.loads(x), C).items()} for x in (a, b)))["lost"]}
        except ValueError: st = None
        res.append({"repo": es[0]["repo"], "sha": es[0]["sha"], "msg": es[0]["msg"], "latest": max(x["date"] for x in es), "before": json.loads(a), "after": json.loads(b), "lost": sorted(lost), "static": None if st is None else sorted(st),
                    "had_pq": any(v["outcome"] == "pq" and c in DEF for (t, c), v in M[a].items()), "text": "MLKEM" in a.upper() and "MLKEM" not in b.upper()})
    rows_all[kind] = res
    S = {"repos_read": len(rows), "status": dict(err), "not_edits": dict(skip), "distinct_edits": len(E), "views": len(V), "views_accepted": len(ok), "replayed": len(res), "repos_with_edits": len({r["repo"] for r in res}), "static_pairs": agree, "static_pq_disagreements": bad}
    for n, f in (("all", lambda r: 1), ("since_openssl_3.5", lambda r: r["latest"] >= "2025-04-08")):
        s = [r for r in res if f(r)]
        for p, pop in (("default", DEF), ("everyone", list(C))):
            T = [bool(set(r["lost"]) & set(pop)) for r in s]
            chk = {"text search": [r["text"] for r in s], "every change": [True] * len(s), "static": [bool(set(r["static"] or []) & set(pop)) for r in s], "12-client set": [bool(set(r["lost"]) & set(W) & set(pop)) for r in s]}
            chk.update({"only " + c: [c in r["lost"] for r in s] for c in PQC if c in pop})
            S[n + "/" + p] = {"edits": len(s), "had_pq": sum(r["had_pq"] for r in s), "losses": sum(T), "lost_by_some_not_all_default": sum(0 < len(set(r["lost"]) & set(DEF)) < len([c for c in DEF if c in PQC]) for r in s),
                              "checks": {k: {"missed": sum(t and not a for t, a in zip(T, v)), "false_alarms": sum(a and not t for t, a in zip(T, v))} for k, v in chk.items()}}
    out[kind] = S
json.dump(out, open(R + "/data/haproxy_replay_summary.json", "w"), indent=1); json.dump(rows_all, open(R + "/data/haproxy_replay.json", "w"), indent=0)
for k, S in out.items():
    print("==", k, {a: b for a, b in S.items() if "/" not in a})
    for a, b in S.items():
        if "/" in a: print("  ", a, {x: y for x, y in b.items() if x != "checks"}); print("      ", {c: (v["missed"], v["false_alarms"]) for c, v in b["checks"].items()})
