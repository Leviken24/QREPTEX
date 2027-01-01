"""Compare the model's predicted group with live nginx for random configurations x all clients."""
import json, os, random, sys, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from qryptex import model, clients, wire
from qryptex.nginx import Nginx, free_ports
N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
U = ["X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024", "X25519", "P-256", "P-384"]
random.seed(20270101)
space = list(model.config_space(U))
S = [(random.choice(space), random.random() < .5, random.random() < .95) for _ in range(N)]
ports = free_ports(N); C = clients.everyone()
body = "ssl_certificate {dir}/c.pem; ssl_certificate_key {dir}/k.pem;\n" + "\n".join(
    "server { listen 127.0.0.1:%d ssl; ssl_ecdh_curve %s; ssl_prefer_server_ciphers %s; ssl_protocols TLSv1.2%s; }"
    % (p, model.render_groups(t), "on" if o else "off", " TLSv1.3" if v else "") for p, (t, o, v) in zip(ports, S))
def one(j):
    p, s, name = j
    r = wire.probe(("127.0.0.1", p), C[name]); want = model.outcome(s, C[name]); g = None
    if s[2]: g = model.select(s[0], s[1], C[name])
    ok = r["outcome"] == want and (g is None or g[0] is None or (r["group"], r["hrr"]) == g)
    return ok, name, s, want, g, r
with Nginx(body) as n, ThreadPoolExecutor(16) as ex:
    t = time.time(); R = list(ex.map(one, [(p, s, c) for p, s in zip(ports, S) for c in C])); dt = time.time() - t
bad = [r for r in R if not r[0]]
print(len(R), "probes", len(bad), "mismatches", "%.2f ms/probe wall" % (dt / len(R) * 1e3), "HRR:", sum(bool(r[4] and r[4][1]) for r in R))
for b in bad[:8]: print(b)
json.dump({"configs": N, "clients": len(C), "probes": len(R), "mismatches": len(bad), "hrr_cases": sum(bool(r[4] and r[4][1]) for r in R),
  "outcomes": {o: sum(r[3] == o for r in R) for o in ("pq", "classical", "fail")}, "wall_s": round(dt, 2)}, open(wire.__file__.rsplit("/", 2)[0] + "/data/model_validation.json", "w"), indent=1)
