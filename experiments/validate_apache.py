"""Compare the Apache prediction with live Apache for random virtual host sets. QRYPTEX_HTTPD names the binary."""
import json, os, random, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import apache, clients, model
B = os.environ.get("QRYPTEX_HTTPD", "/opt/httpd/bin/httpd"); random.seed(20270101); C = clients.everyone(); n = bad = pq = 0
sp = list(model.config_space(["X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024", "X25519", "P-256", "P-384"]))
pick = lambda *x: random.choice(x)
for rnd in range(6):
    V = []
    for l in range(60):
        for i in range(pick(1, 2, 3)):
            V.append({"listen": [str(1000 + l)], "names": ["h%d.test" % i] + pick([], ["*.w.test"], ["a.w.test", "x?.test"]), "groups": pick(None, model.render_groups(random.choice(sp)), model.render_groups(random.choice(sp))),
                      "protocol": pick(None, None, ["tlsv1.2"], ["tlsv1.2", "tlsv1.3"], ["tlsv1.3"]), "pref": pick(None, True, False)})
    m = apache.measure_view(V, C, B); p = apache.predict(V, C); assert m.keys() == p.keys()
    d = [(k, m[k], p[k]) for k in m if m[k]["outcome"] != p[k]]; n += len(m); bad += len(d); pq += sum((a["outcome"] == "pq") != (b == "pq") for _, a, b in d)
    for x in d[:3]: print(x, [h for h in V if x[0][0][0] in h["listen"]])
print(n, "probes;", bad, "outcome mismatches;", pq, "on post-quantum")
json.dump({"probes": n, "mismatches": bad, "pq_mismatches": pq}, open(R + "/data/apache_validation.json", "w"))
