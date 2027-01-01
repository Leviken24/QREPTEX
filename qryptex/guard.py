"""Before/after comparison of post-quantum delivery."""
from concurrent.futures import ThreadPoolExecutor
from . import wire
from .nginx import Nginx, free_ports
from .view import plan

CERT = "ssl_certificate {dir}/c.pem; ssl_certificate_key {dir}/k.pem;\n"


def measure(targets, clients, workers=8, sni=lambda t: t[1]):
    """{(target, client): probe result}"""
    jobs = [(t, a, c) for t, a in targets.items() for c in clients]
    with ThreadPoolExecutor(workers) as ex:
        res = ex.map(lambda j: wire.probe(j[1], clients[j[2]], sni(j[0])), jobs)
        return {(j[0], j[2]): r for j, r in zip(jobs, res)}


def measure_view(view, clients, binary=None):
    it = iter(free_ports(max(1, sum(len(s["listen"]) for s in view))))
    text, targets = plan(view, lambda: next(it))
    with Nginx(CERT + text, binary):
        return measure(targets, clients)


def compare(before, after):
    """Losses, gains, and endpoints that vanished. An endpoint that vanished is reported, never passed silently."""
    lost, gained, locked_out = [], [], []
    gone = sorted({str(t) for t, _ in before} - {str(t) for t, _ in after})
    for k, b in before.items():
        a = after.get(k)
        if a is None:
            continue
        row = {"listener": k[0][0], "sni": k[0][1], "client": k[1], "before": b["group"] if "group" in b else b.get("error"),
               "after": a.get("group") or a.get("error") or "TLS 1.2 key exchange"}
        if b["outcome"] == "pq" and a["outcome"] != "pq":
            lost.append(row)
        elif b["outcome"] != "pq" and a["outcome"] == "pq":
            gained.append(row)
        if b["outcome"] == "classical" and a["outcome"] == "fail":
            locked_out.append(row)
    return {"lost": lost, "gained": gained, "vanished": gone, "locked_out": locked_out}
