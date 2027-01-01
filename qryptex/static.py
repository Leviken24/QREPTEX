"""Predict delivery from the TLS view alone: no nginx needed, but only as good as the model.

Names sharing a listener get the *default* server's groups, whatever their own block says.
"""
from . import model
from .view import _port, _sni


def _server(tls, proto_from):
    groups = tls.get("ssl_ecdh_curve", ["auto"])[0]
    for args in tls.get("ssl_conf_command", []):
        groups = args[1]
    return (model.parse_groups(groups), tls.get("ssl_prefer_server_ciphers", ["off"])[0].lower() == "on",
            "tlsv1.3" in [p.lower() for p in proto_from.get("ssl_protocols", ["TLSv1.2", "TLSv1.3"])])   # nginx ignores case


def predict(view, clients, naive=False):
    """{((port, sni), client): outcome}. naive=True trusts each server block on its own."""
    by, out = {}, {}
    for s in view:
        for listen, d in s["listen"]:
            by.setdefault(_port(listen), []).append((s, d))
    for port, ss in by.items():
        dflt = next((s for s, d in ss if d), ss[0][0])
        names = {None: dflt}
        for s, _ in ss:
            for n in map(_sni, s["names"]):
                names.setdefault(n, s)
        for n, s in names.items():
            srv = _server((s if naive else dflt)["tls"], s["tls"])
            for c, h in clients.items():
                out[((port, n), c)] = model.outcome(srv, h)
    return out
