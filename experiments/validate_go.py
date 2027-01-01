"""Compare the predictions for Caddy and Traefik with live servers. QRYPTEX_CADDY and QRYPTEX_TRAEFIK name the binaries."""
import json, os, random, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import clients, goservers as G
random.seed(20270102); C = clients.everyone(); res = {}
CN = ["x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "x25519", "secp256r1", "secp384r1", "secp521r1"]
def curves(CN=CN): return random.choice([None, random.sample(CN, random.randint(1, len(CN))), random.sample(CN, random.randint(1, 3)), random.sample(CN[-4:], random.randint(1, 3))])
for name in sys.argv[1:] or ["caddy", "traefik"]:
    n, bad = 0, []
    for _ in range(4):
        if name == "caddy": V = [{"port": str(1000 + i % 6), "host": random.choice(["h%d.test", "*.w%d.test"]) % i, "curves": curves([c for c in CN if c in G.CADDY_CURVES]), "max": random.choice([None, None, None, "tls1.2", "tls1.3"])} for i in range(55)]
        else: V = {"options o%d" % i: {"curves": curves(), "max": random.choice([None, None, None, "VersionTLS12", "VersionTLS13"])} for i in range(55)}
        m = getattr(G, "measure_" + name)(V, C); p = getattr(G, "predict_" + name)(V, C); assert m.keys() == p.keys()
        n += len(m); bad += [(k, m[k], p[k], [v for v in (V if name == "caddy" else [V[k[0][1]]]) if name != "caddy" or v["host"].replace("*", "wild") == k[0][1]]) for k in m if m[k]["outcome"] != p[k]]
    print(name, n, "probes;", len(bad), "mismatches"); [print("  ", b) for b in bad[:4]]; res[name] = {"probes": n, "mismatches": len(bad)}
    json.dump(res[name], open(R + "/data/%s_validation.json" % name, "w"))
