"""Why did each replayed loss happen? Mechanical rules on the two TLS views."""
import collections, json, os, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
O = "nginx_general_" if "nginx-general" in sys.argv else ""
def cause(r):
    g = lambda v: " ".join(str(s["tls"].get(k, "")) for s in v for k in ("ssl_ecdh_curve", "ssl_conf_command"))
    b, a = g(r["before"]), g(r["after"]); t13 = lambda v: all("TLSv1.3" in s["tls"].get("ssl_protocols", ["TLSv1.3"]) for s in v)
    if t13(r["before"]) and not t13(r["after"]): return "TLS 1.3 switched off"
    if "MLKEM" in a: return "hybrid named, but in a flat ':' list"
    if "MLKEM" in b: return "hybrid group removed"
    if b != a: return "classical-only group list written over a default that had PQ"
    return "other (listener or server layout)"
rows = [r for r in json.load(open(R + "/%sreplay.json" % O)) if r["lost"]]; out = {}
D = {c for c in json.load(open(R + "/../qryptex/data/captured_clients.json"))}
for n, f in (("all", lambda r: 1), ("since_openssl_3.5", lambda r: r["latest"] >= "2025-04-08")):
    S = [r for r in rows if f(r)]; out[n] = {}
    for c, k in collections.Counter(cause(r) for r in S).most_common():
        out[n][c] = {"edits": k, "hits_default_clients": sum(cause(r) == c and bool(set(r["lost"]) & D) for r in S)}
json.dump(out, open(R + "/%sloss_causes.json" % O, "w"), indent=1); print(json.dumps(out, indent=1))
import re
pq = [r for r in json.load(open(R + "/%sreplay.json" % O)) if "MLKEM" in json.dumps(r["after"]) and "MLKEM" not in json.dumps(r["before"])]
print("edits that introduce a hybrid by name:", len(pq), "of which cost a retry-type client PQ:", sum(bool(r["lost"]) for r in pq), "gained for default clients:", sum(r["gained"] for r in pq))
