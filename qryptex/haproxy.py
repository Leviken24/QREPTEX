"""HAProxy support: read `bind ... ssl` lines, replay them, and predict them.

Unlike nginx, HAProxy turns server preference ON unless `prefer-client-ciphers` is set.
"""
import os, shlex, shutil, signal, subprocess, tempfile, time
from . import model
from .nginx import free_ports, make_cert
from .view import TEMPLATE, Unusable

HAPROXY = os.environ.get("QRYPTEX_HAPROXY", "haproxy")
SECTIONS = {"global", "defaults", "frontend", "backend", "listen", "peers", "resolvers", "userlist", "program", "cache", "ring",
            "http-errors", "mailers", "log-forward", "fcgi-app", "crt-store", "traces", "log-profile", "acme", "healthcheck"}
VER = {"SSLv3": 0, "TLSv1.0": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}
FLAGS = {"no-tlsv13", "no-tlsv12", "prefer-client-ciphers"}


def looks_like(path):
    try:
        with open(path, errors="replace") as f:
            words = [l.split()[0] for l in f if l.split() and not l.lstrip().startswith("#")]
    except OSError as ex:
        raise Unusable(str(ex))
    return bool(words) and words[0] in SECTIONS | {".if"} and not any(l.endswith("{") for l in words[:1])


def _opts(a):
    """Settings that matter, from a bind line or ssl-default-bind-options."""
    o, i = {}, 0
    while i < len(a):
        w = a[i]
        if w in ("curves", "ecdhe", "ssl-min-ver", "ssl-max-ver") and i + 1 < len(a):
            o[w] = a[i + 1]; i += 1
        elif w.startswith("force-tlsv1"):     # shorthand for min = max; whatever comes last wins
            o["ssl-min-ver"] = o["ssl-max-ver"] = "TLSv1." + w[-1]
        elif w in FLAGS:
            o[w] = True
        elif w == "crt-list":
            o["crt-list"] = True; i += 1
        i += 1
    return o


def extract(path):
    sect, dflt, binds = None, {}, []
    with open(path, errors="replace") as f:
        for line in f:
            if "{%" in line or "<%" in line:
                raise Unusable("template logic")
            try:
                w = shlex.split(line, comments=True)
            except ValueError:
                raise Unusable("parse: unbalanced quotes")
            if not w:
                continue
            if w[0] in SECTIONS:
                sect = w[0]
            elif w[0] in (".if", ".elif"):
                raise Unusable("conditional blocks are not supported")
            elif sect == "global" and w[0] == "ssl-default-bind-curves" and len(w) > 1:
                dflt["curves"] = w[1]
            elif sect == "global" and w[0] == "ssl-default-bind-options":
                dflt.update(_opts(w[1:]))
            elif sect in ("frontend", "listen") and w[0] == "bind" and "ssl" in w[2:]:
                own = _opts(w[2:])
                if "crt-list" in own:
                    raise Unusable("crt-list can set groups per name and is not supported")
                for addr in w[1].split(","):
                    if addr.startswith("quic"):
                        continue
                    binds.append({"port": addr.rsplit(":", 1)[-1], "own": own})
    out = []
    for b in binds:
        o = {**dflt, **b["own"]}
        if any(TEMPLATE.search(str(v)) for v in o.values()):
            raise Unusable("template value")
        out.append({"port": b["port"], "opts": o})
    return out


def _unique(view):
    seen = {}
    for b in view:
        seen.setdefault(b["port"], b)
    return list(seen.values())


def measure_view(view, clients, binary=None):
    from .guard import measure
    view = _unique(view); ports = free_ports(len(view)); d = tempfile.mkdtemp(prefix="qryptex-")
    binary = binary or HAPROXY
    try:
        make_cert(d)
        with open(d + "/all.pem", "w") as f:
            f.write(open(d + "/c.pem").read() + open(d + "/k.pem").read())
        with open(d + "/h.cfg", "w") as f:
            f.write("global\n  maxconn 2000\ndefaults\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n")
            for i, (b, p) in enumerate(zip(view, ports)):
                f.write("frontend f%d\n  bind 127.0.0.1:%d ssl crt %s/all.pem %s\n" % (i, p, d, " ".join(
                    k if v is True else "%s %s" % (k, v) for k, v in b["opts"].items())))
        t = subprocess.run([binary, "-c", "-f", d + "/h.cfg"], capture_output=True, text=True)
        if t.returncode:
            raise ValueError((t.stderr + t.stdout).strip()[-600:])
        pr = subprocess.Popen([binary, "-db", "-f", d + "/h.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import socket
            for _ in range(200):
                try:
                    socket.create_connection(("127.0.0.1", ports[-1]), 1).close(); break
                except OSError:
                    if pr.poll() is not None:
                        raise ValueError("haproxy exited")
                    time.sleep(0.02)
            return measure({(b["port"], None): ("127.0.0.1", p) for b, p in zip(view, ports)}, clients)
        finally:
            pr.send_signal(signal.SIGTERM)
            try:
                pr.wait(5)
            except subprocess.TimeoutExpired:
                pr.kill(); pr.wait()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def server(opts):
    lo, hi = VER.get(opts.get("ssl-min-ver"), 3), VER.get(opts.get("ssl-max-ver"), 4)
    ranged = "ssl-min-ver" in opts or "ssl-max-ver" in opts    # HAProxy then ignores the no-* options
    return (model.parse_groups(opts.get("curves") or opts.get("ecdhe") or "auto"), "prefer-client-ciphers" not in opts,
            lo <= 4 <= hi and (ranged or "no-tlsv13" not in opts))


def predict(view, clients):
    return {((b["port"], None), c): model.outcome(server(b["opts"]), h) for b in _unique(view) for c, h in clients.items()}
