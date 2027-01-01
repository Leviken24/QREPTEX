"""Model versus live HAProxy for random bind lines x all clients."""
import json, os, random, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import clients, haproxy, model
U = ["X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024", "X25519", "P-256", "P-384"]
random.seed(20270101); sp = list(model.config_space(U)); C = clients.everyone(); V = []
for i in range(500):
    o = {"curves": model.render_groups(random.choice(sp))} if random.random() < .9 else {}
    if random.random() < .5: o["prefer-client-ciphers"] = True
    words = random.sample(["no-tlsv13", "force-tlsv12", "force-tlsv13", "ssl-min-ver TLSv1.2", "ssl-min-ver TLSv1.3", "ssl-max-ver TLSv1.2", "ssl-max-ver TLSv1.3"], random.choice([0, 0, 1, 2, 3]))
    o.update(haproxy._opts(" ".join(words).split()))
    if o.get("ssl-min-ver", "") > o.get("ssl-max-ver", "TLSv1.3"): del o["ssl-min-ver"]
    V.append({"port": str(i), "opts": o})
M = haproxy.measure_view(V, C, "/home/user/src/haproxy/haproxy"); P = haproxy.predict(V, C)
bad = [(V[int(k[0][0])], k[1], v, P[k]) for k, v in M.items() if v["outcome"] != P[k]]
pqbad = [b for b in bad if (b[2]["outcome"] == "pq") != (b[3] == "pq")]
print(len(M), "probes;", len(bad), "outcome mismatches;", len(pqbad), "on post-quantum"); [print(b) for b in bad[:5]]
json.dump({"probes": len(M), "mismatches": len(bad), "pq_mismatches": len(pqbad)}, open(R + "/data/haproxy_validation.json", "w"))
