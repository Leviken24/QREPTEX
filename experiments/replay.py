"""Replay mined edits on live nginx and score cheaper checks (see PROTOCOL.md)."""
import collections, json, math, os, random, sys, subprocess, time
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from concurrent.futures import ThreadPoolExecutor
from qryptex import clients, guard, static, view, wire
from qryptex.nginx import Nginx, NGINX, free_ports, make_cert
C = clients.everyone(); DEF = list(clients.default()); ALL = list(C)
G = sys.argv[1] + "-" if len(sys.argv) > 1 else ""   # "" = group sample, or nginx-general
O = (G[:-1].replace("-", "_") + "_") if G else ""
rows = [json.loads(l) for l in open(R + "/data/%smined.jsonl" % G)]
skip = collections.Counter(); err = collections.Counter(); edits = {}
for r in rows:
    skip.update(r["skip"]); err[r.get("error", "ok")] += 1
    for e in r["edits"]:
        k = (view.key(e["before"]), view.key(e["after"]))
        e["repo"] = r["repo"]; edits.setdefault(k, []).append(e)
views = {k: json.loads(k) for p in edits for k in p}
def size(v): return sum(len(s["names"]) for s in v)
views = {k: v for k, v in views.items() if size(v) <= 200}
# 1. which views does a modern nginx accept at all?
import tempfile; cd = tempfile.mkdtemp(); make_cert(cd); os.makedirs(cd + "/logs")
def accepts(k):
    it = iter(range(20000, 60000)); text, _ = view.plan(views[k], lambda: next(it))
    f = tempfile.mktemp(dir=cd); open(f, "w").write("pid %s/p;error_log %s/e;events{}http{access_log off;%s\n%s}" % (cd, cd, guard.CERT.replace("{dir}", cd), text))
    r = subprocess.run([NGINX, "-p", cd, "-c", f, "-t"], capture_output=True, text=True); os.unlink(f)
    return k, r.returncode == 0, next((l for l in r.stderr.splitlines() if "[emerg]" in l), "")
with ThreadPoolExecutor(4) as ex: acc = list(ex.map(accepts, views))
ok = [k for k, a, _ in acc if a]; why = collections.Counter(m.split("[emerg]")[-1].split(" in /")[0].split("(")[0].strip()[:60] for _, a, m in acc if not a)
# 2. measure accepted views live, 150 per nginx process
M = {}; t0 = time.time(); probes = 0
for i in range(0, len(ok), 150):
    batch = ok[i:i + 150]; ports = iter(free_ports(sum(sum(len(s["listen"]) for s in views[k]) for k in batch)))
    text, tg = [], {}
    for k in batch:
        t, targets = view.plan(views[k], lambda: next(ports)); text.append(t)
        for x, a in targets.items(): tg[(k,) + x] = a
    with Nginx("server_names_hash_max_size 8192; server_names_hash_bucket_size 512;\n" + guard.CERT + "\n".join(text)):
        # ((key,port),sni) keeps guard.measure's target[1] == sni convention
        m = guard.measure({((t[0], t[1]), t[2]): a for t, a in tg.items()}, C)
    probes += len(m)
    for ((k, p), s), c in m: M.setdefault(k, {})[((p, s), c)] = m[(((k, p), s), c)]
wall = time.time() - t0
W = {n: clients.witness(n) for n in ("witness", "witness-all")}
res = []
for (a, b), es in edits.items():
    if a not in M or b not in M: continue
    d = guard.compare(M[a], M[b]); e = min(es, key=lambda x: x["date"])
    def st(naive):
        try: x, y = ({k: {"outcome": v} for k, v in static.predict(views[q], C, naive).items()} for q in (a, b))
        except ValueError: return None
        return sorted({r["client"] for r in guard.compare(x, y)["lost"]})
    common = {t for t, _ in M[a]} & {t for t, _ in M[b]}
    had = any(v["outcome"] == "pq" for (t, c), v in M[a].items() if t in common and c in DEF)
    txt = ("MLKEM" in a.upper(), "MLKEM" in b.upper())
    res.append({"repo": e["repo"], "sha": e["sha"], "date": e["date"], "latest": max(x["date"] for x in es), "path": e["path"], "msg": e["msg"], "copies": len(es), "comparable": bool(common), "had_pq": had,
        "lost": sorted({r["client"] for r in d["lost"]}), "gained": bool([r for r in d["gained"] if r["client"] in DEF]), "text_lost": txt[0] and not txt[1], "static": st(False), "naive": st(True), "before": views[a], "after": views[b]})
res = [r for r in res if r["comparable"]]
json.dump(res, open(R + "/data/%sreplay.json" % O, "w"), indent=0)
def wilson(k, n):
    if not n: return None
    z = 1.96; p = k / n; c = (p + z * z / 2 / n) / (1 + z * z / n); h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n) / (1 + z * z / n); return [round(c - h, 3), round(c + h, 3)]
def boot(S, pop, n=10000):
    """95% interval resampling whole repositories, since their edits are not independent."""
    by = collections.defaultdict(lambda: [0, 0])
    for r in S: by[r["repo"]][0] += bool(set(r["lost"]) & set(pop)); by[r["repo"]][1] += 1
    by = list(by.values()); rnd = random.Random(1)
    if not by: return None
    q = sorted(sum(a for a, _ in d) / sum(b for _, b in d) for d in (rnd.choices(by, k=len(by)) for _ in range(n)))
    return [round(q[int(.025 * n)], 3), round(q[int(.975 * n)], 3)]
TLS = ("ssl_protocols", "ssl_ecdh_curve", "ssl_conf_command", "ssl_prefer_server_ciphers")
def sets_tls(r):   # the edit changes a TLS value, not just names, ports or the number of identical servers
    f = lambda v: {json.dumps({k: s["tls"].get(k) for k in TLS}, sort_keys=True) for s in v}
    return f(r["before"]) != f(r["after"])
def score(S, pop):
    truth = [bool(set(r["lost"]) & set(pop)) for r in S]; n, L = len(S), sum(truth); out = {"edits": n, "losses": L, "loss_rate": round(L / n, 3) if n else None, "ci95": wilson(L, n), "ci95_by_repo": boot(S, pop), "had_pq_before": sum(r["had_pq"] for r in S), "partial_losses": sum(bool(set(r["lost"]) & set(pop)) and not {c for c in pop if c in PQC} <= set(r["lost"]) for r in S), "repos": len({r["repo"] for r in S}), "checks": {}}
    chk = {"text search for MLKEM": lambda r: r["text_lost"], "alert on every TLS change": lambda r: True, "static model, default-server aware": lambda r: bool(set(r["static"] or []) & set(pop)), "static model, block by block": lambda r: bool(set(r["naive"] or []) & set(pop)), "witness set": lambda r: bool(set(r["lost"]) & set(W["witness" if pop is DEF else "witness-all"]))}
    for c in pop:
        if c in PQC: chk["only " + c] = lambda r, c=c: c in r["lost"]
    for n_, f in chk.items():
        al = [f(r) for r in S]; out["checks"][n_] = {"caught": sum(x and t for x, t in zip(al, truth)), "missed": sum(t and not x for x, t in zip(al, truth)), "false_alarms": sum(x and not t for x, t in zip(al, truth))}
    return out
PQC = {c for c in ALL if any(g in wire.PQ for g in C[c]["groups"])}
new = [r for r in res if r["latest"] >= "2025-04-08"]; old = [r for r in res if r["latest"] < "2025-04-08"]
S = {"repos_read": len(rows), "repo_status": dict(err), "not_edits": dict(skip), "raw_edits": sum(map(len, edits.values())), "distinct_edits": len(edits), "views": len(views), "views_accepted": len(ok), "rejected_reasons": why.most_common(8),
     "probes": probes, "probe_wall_s": round(wall, 1), "replayed_edits": len(res)}
for n, s in (("all", res), ("since_openssl_3.5", new), ("before_openssl_3.5", old), ("since_tls_setting_changed", [r for r in new if sets_tls(r)]), ("all_tls_setting_changed", [r for r in res if sets_tls(r)])): S[n] = {"default": score(s, DEF), "everyone": score(s, ALL)}
json.dump(S, open(R + "/data/%sreplay_summary.json" % O, "w"), indent=1)
print(json.dumps({k: v for k, v in S.items() if not isinstance(v, dict) or "default" not in v}, indent=0))
bad = []; npred = 0
for k in M:
    try: q = static.predict(views[k], C)
    except ValueError: continue
    for t, v in M[k].items():
        if t in q:
            npred += 1
            if (v["outcome"] == "pq") != (q[t] == "pq"): bad.append((k, t, v, q[t]))
S["static_vs_live"] = {"endpoint_client_pairs": npred, "pq_disagreements": len(bad), "views": len({b[0] for b in bad})}
json.dump(S, open(R + "/data/%sreplay_summary.json" % O, "w"), indent=1)
print(S["static_vs_live"]); [print(b) for b in bad[:3]]
for n in ("all", "since_openssl_3.5", "before_openssl_3.5", "since_tls_setting_changed", "all_tls_setting_changed"):
    for p in ("default", "everyone"):
        x = S[n][p]; print("\n", n, p, {k: v for k, v in x.items() if k != "checks"})
        for c, v in x["checks"].items(): print("   ", c, v)
