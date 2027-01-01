"""A client built from Cloudflare's documentation (not recorded): its connection to origin servers.

Sources, read 2027-01-01:
  developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/   (modified 2026-12-15)
  developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/       (modified 2026-12-17)
One key share is sent first. Before a zone is scanned it is X25519, with X25519MLKEM768 only advertised (Free, Pro, Business) or not offered
(Enterprise). After a scan it is the group the scan chose. The order of the advertised groups is not documented, so every order is tried.
"""
import collections, itertools, json, os, random, sys
from concurrent.futures import ThreadPoolExecutor
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import clients, guard, haproxy, model, static, view, wire
from qryptex.nginx import Nginx, free_ports
from qryptex.witness import losses, minimum_hitting_sets, sound
H = "X25519MLKEM768"; CL = ["X25519", "P-256", "P-384", "P-521"]; ALL5 = [H] + CL
STATES = {"Cloudflare origin, not yet scanned": "X25519", "Cloudflare origin, scan chose the hybrid": H, "Cloudflare origin, scan chose P-256": "P-256", "Cloudflare origin, scan chose P-384": "P-384"}
mk = lambda share, order: {"shares": [share], "groups": list(order), "tls13": True, "tls12": True}
out = {}
# 1. does the undocumented order matter for post-quantum delivery?
S = [(t, p, True) for t in model.config_space(ALL5) for p in (False, True)]; reps = {}; out["order"] = {}
for n, sh in STATES.items():
    col = {}; diff = set(); ref = None
    for o in itertools.permutations(ALL5):
        c = mk(sh, o); v = bytes(model.outcome(s, c) == "pq" for s in S); col.setdefault(v, o); ref = ref or v
        if v != ref: diff |= {i for i, (a, b) in enumerate(zip(v, ref)) if a != b}
    reps[n] = list(col.values()); out["order"][n] = {"server_settings": len(S), "distinct_behaviours": len(col), "settings_where_order_matters": len(diff)}
    print(n, out["order"][n])
# 2. minimum probe sets with every distinct Cloudflare behaviour added
U3 = [H, "P256MLKEM768", "P384MLKEM1024", "X25519", "P-256", "P-384"]; out["witness"] = []
for un, U in (("one hybrid", U3[:1] + U3[3:]), ("three hybrids", U3)):
    sp = [(t, p, v) for t in model.config_space(U) for p in (False, True) for v in (True, False)]
    for pn, base in (("default clients", clients.default()), ("default + configured", clients.everyone())):
        for add, st in (("none", []), ("not yet scanned", list(STATES)[:1]), ("all Cloudflare states", list(STATES))):
            C = dict(base); C.update({"%s #%d" % (n, i): mk(STATES[n], o) for n in st for i, o in enumerate(reps[n])}); names = list(C)
            V = {sum(1 << i for i, c in enumerate(C.values()) if model.outcome(s, c) == "pq") for s in sp}; P = {(a, b) for a in V for b in V}
            M = minimum_hitting_sets(losses(P), len(names)); W = clients.witness("witness" if pn == "default clients" else "witness-all")
            r = {"universe": un, "population": pn, "cloudflare": add, "clients": len(names), "minimum_size": bin(M[0]).count("1"), "example": [x for i, x in enumerate(names) if M[0] >> i & 1],
                 "published_set_still_sound": sound(sum(1 << names.index(w) for w in W), P)}
            out["witness"].append(r); print({k: v for k, v in r.items() if k != "example"}, [x for x in r["example"] if "Cloudflare" in x], flush=True)
# 3. live check on nginx and HAProxy
C = {"%s #%d" % (n, i): mk(STATES[n], o) for n in STATES for i, o in enumerate(reps[n])}
json.dump(C, open(R + "/qryptex/data/documented_clients.json", "w"), indent=1)
random.seed(7); N = 600; sp = list(model.config_space(ALL5)); T = [(random.choice(sp), random.random() < .5, True) for _ in range(N)]; ports = free_ports(N)
body = "ssl_certificate {dir}/c.pem; ssl_certificate_key {dir}/k.pem;\n" + "\n".join("server{listen 127.0.0.1:%d ssl;ssl_ecdh_curve %s;ssl_prefer_server_ciphers %s;ssl_protocols TLSv1.2 TLSv1.3;}" % (p, model.render_groups(t), "on" if o else "off") for p, (t, o, _) in zip(ports, T))
with Nginx(body), ThreadPoolExecutor(8) as ex:
    bad = sum(ex.map(lambda j: wire.probe(("127.0.0.1", j[0]), j[2])["outcome"] != model.outcome(j[1], j[2]), [(p, s, c) for p, s in zip(ports, T) for c in C.values()]))
HV = [{"port": str(1000 + i), "opts": {"curves": model.render_groups(random.choice(sp)), **({"prefer-client-ciphers": True} if i % 2 else {})}} for i in range(300)]
m = haproxy.measure_view(HV, C, os.environ.get("QRYPTEX_HAPROXY", "/home/user/src/haproxy/haproxy")); p = haproxy.predict(HV, C)
out["live"] = {"nginx_probes": N * len(C), "nginx_mismatches": bad, "haproxy_probes": len(m), "haproxy_mismatches": sum(m[k]["outcome"] != p[k] for k in m)}; print(out["live"])
# 4. what the replayed edits would do to it (predicted; the predictor had no disagreement with live nginx on either sample)
E = clients.everyone(); DEF = clients.default(); out["replay"] = {}
for name, f in (("group sample", "replay"), ("general sample", "nginx_general_replay")):
    rows = [r for r in json.load(open(R + "/data/%s.json" % f)) if (r.get("latest", "9") >= "2025-04-08") and r.get("since_openssl_3.5", True)]; cnt = collections.Counter(); new = collections.Counter(); k = 0
    for r in rows:
        try: a, b = ({q: {"outcome": v} for q, v in static.predict(r[s], C).items()} for s in ("before", "after"))
        except ValueError: continue
        k += 1; lost = {x["client"] for x in guard.compare(a, b)["lost"]}; cnt.update(lost)
        new.update(c for c in lost if not set(r["lost"]) & set(DEF)); cnt["any state"] += bool(lost); new["any state"] += bool(lost) and not set(r["lost"]) & set(DEF)
    out["replay"][name] = {"edits": len(rows), "predicted": k, "losses": dict(cnt), "losses_no_default_client_sees": dict(new)}; print(name, json.dumps(out["replay"][name], indent=1))
json.dump(out, open(R + "/data/cloudflare.json", "w"), indent=1)
