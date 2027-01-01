"""Caddy and Traefik. Both are written in Go, whose TLS library picks a group by its own rules: see model.select_go.

Checked against live Caddy 2.11 and Traefik 3.8 by experiments/validate_go.py.
"""
import os, re, shutil, signal, socket, subprocess, tempfile, time
from . import model
from .nginx import free_ports, make_cert
from .view import Unusable

CADDY, TRAEFIK = os.environ.get("QRYPTEX_CADDY", "caddy"), os.environ.get("QRYPTEX_TRAEFIK", "traefik")
CADDY_CURVES = {"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}        # Caddy accepts no other name
CADDY_DEFAULT = frozenset({"X25519MLKEM768", "X25519", "P-256"})
NGINX_WORDS = {"server", "http", "events", "stream", "upstream", "location", "map", "geo", "types", "mail", "if", "split_clients"}
GO_NAME = {"curvep256": "P-256", "curvep384": "P-384", "curvep521": "P-521"}
TRAEFIK_HINT = re.compile(r"curvePreferences|VersionTLS1|kind:\s*[\"']?TLSOption\b|^\s*(entryPoints|routers)\s*:|^\s*\[+(tls|http)\.", re.M)
HOLE = re.compile(r"\{\{|\{%|<%|\{\$|\{env\.|\$\{")


def group(name):
    g = GO_NAME.get(name.lower()) or model.ALIAS.get(name.lower())
    if g not in model.GO_ORDER:
        raise ValueError("unknown curve %r" % name)
    return g


# ---- Caddy
def looks_like_caddy(text):
    """Blocks opened by a site address, and no semicolons at line ends."""
    for l in text.split("\n"):
        l = re.sub(r"(^|\s)#.*", "", l).strip()
        if l:
            return not l.endswith(";") and not l.startswith("<") and (l == "{" or l.endswith("{") and l.split()[0].rstrip("{") not in NGINX_WORDS or
                                                 bool(re.fullmatch(r"(https?://)?(\*\.)?[\w.-]*(:\d+)?(\s*,\s*\S+)*", l)) and ("." in l or ":" in l or l == "localhost"))
    return False


def _words(line):
    out, cur, q = [], None, None
    for c in line:
        if q:
            if c == q: q = None
            else: cur += c
        elif c in "\"`" and cur is None: q = c; cur = ""
        elif c.isspace():
            if cur is not None: out.append(cur)
            cur = None
        elif c == "#" and cur is None: break
        else: cur = (cur or "") + c
    if q:
        raise Unusable("a quoted text over several lines is not supported")
    return out + [cur] if cur is not None else out


def _blocks(text):
    """[(words, children or None)]"""
    top = []; stack = [top]
    for l in text.split("\n"):
        w = _words(l)
        if not w: continue
        if any(x.startswith("<<") for x in w): raise Unusable("a heredoc is not supported")
        if w == ["}"]:
            if len(stack) == 1: raise Unusable("parse: there is a } too many")
            stack.pop(); continue
        kids = [] if w[-1] == "{" else None
        stack[-1].append((w[:-1] if kids is not None else w, kids))
        if kids is not None: stack.append(kids)
    if len(stack) > 1: raise Unusable("parse: a { is never closed")
    return top


def _site(addr):
    m = re.fullmatch(r"(?:(https?)://)?([^:/]*)(?::(\d+))?(/.*)?", addr.lower())
    if not m: raise Unusable("site address %r is not supported" % addr)
    scheme, host, port, _ = m.groups()
    return None if scheme == "http" or port == "80" else (port or "443", host)


def parse_caddy(text):
    top = _blocks(text)
    if top and top[0] == ([], top[0][1]): top = top[1:]                  # global options
    snippets = {w[0][1:-1]: k for w, k in top if k is not None and len(w) == 1 and re.fullmatch(r"\(.+\)", w[0])}
    sites = [(w, k) for w, k in top if k is not None and not (len(w) == 1 and re.fullmatch(r"\(.+\)", w[0]))]
    loose = [(w, k) for w, k in top if k is None and w[0] != "import"]
    if loose and sites and top[0] == loose[0]: sites, loose = [(top[0][0], top[1:])], []        # one site without braces
    elif loose and not sites: sites, loose = [(top[0][0], top[1:])], []
    if loose: raise Unusable("parse: %r is outside a site" % " ".join(loose[0][0])[:40])
    def expand(ds, depth=0):
        for w, k in ds:
            if w and w[0] == "import":
                if len(w) != 2 or w[1] not in snippets or depth > 8: 
                    if len(w) > 1 and w[1] in snippets: raise Unusable("import with arguments is not supported")
                    continue                                                # another file: not followed
                yield from expand(snippets[w[1]], depth + 1)
            else: yield w, k
    out = []
    for w, kids in sites:
        o = {"curves": None, "max": None}
        for d, sub in expand(kids):
            if d and d[0] == "tls" and sub:
                for x, _ in expand(sub):
                    if x[0] in ("curves", "protocols") and any(HOLE.search(y) for y in x): raise Unusable("template value in " + x[0])
                    if x[0] == "curves" and len(x) > 1: o["curves"] = (o["curves"] or []) + x[1:]
                    elif x[0] == "protocols" and len(x) > 2: o["max"] = x[2]
        for a in " ".join(w).replace(",", " ").split():
            if HOLE.search(a): raise Unusable("template value in a site address")
            s = _site(a)
            if s: out.append({"port": s[0], "host": s[1], **o})
    return out


def caddy_server(o):
    for c in o["curves"] or []:
        if c not in CADDY_CURVES: raise ValueError("Caddy does not know the curve %r" % c)
    return frozenset(map(group, o["curves"])) if o["curves"] else CADDY_DEFAULT, "go", o["max"] != "tls1.2"


def _caddy_points(view):
    out = {}
    for o in view: out.setdefault((o["port"], o["host"].replace("*", "wild") or None), o)
    return out


def predict_caddy(view, clients):
    return {(k, c): model.outcome(caddy_server(o), x) for k, o in _caddy_points(view).items() for c, x in clients.items()}


# ---- Traefik
def looks_like_traefik(text):
    return bool(TRAEFIK_HINT.search(text))


def _load(text):
    if HOLE.search(text): raise Unusable("template logic")
    if re.search(r"^\s*\[", text, re.M) and not re.search(r"^\s*[\w-]+:(\s|$)", text, re.M):
        try: import tomllib
        except ImportError: raise Unusable("TOML needs Python 3.11 or later")
        try: return [tomllib.loads(text)]
        except tomllib.TOMLDecodeError as ex: raise Unusable("parse: %s" % ex)
    import yaml
    try: return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except yaml.YAMLError as ex: raise Unusable("parse: " + str(ex).split("\n")[0])


def _dict(x):
    return x if isinstance(x, dict) else {}


def parse_traefik(text):
    """{name: {"curves", "max"}}: every set of TLS options, and every router with the set that it uses."""
    opts, use = {}, {}
    def add(name, o):
        o = _dict(o); c = o.get("curvePreferences"); m = o.get("maxVersion")
        if c is not None and not (isinstance(c, list) and all(isinstance(x, str) for x in c)): raise Unusable("curvePreferences is not a list of names")
        opts[name] = {"curves": c or None, "max": m}
    for d in _load(text):
        if d.get("kind") == "TLSOption": add(str(_dict(d.get("metadata")).get("name", "default")), d.get("spec")); continue
        if "kind" in d: continue
        for n, o in _dict(_dict(d.get("tls")).get("options")).items(): add(str(n), o)
        for n, r in _dict(_dict(d.get("http")).get("routers")).items():
            t = _dict(r).get("tls")
            if t or t == {}: use["router " + str(n)] = str(_dict(t).get("options", "default")).split("@")[0]
    if not opts and not use: return {}
    opts.setdefault("default", {"curves": None, "max": None})
    for r, o in use.items():
        if o not in opts: raise Unusable("the TLS options %r are in another file" % o)
    return {**{"options " + n: o for n, o in opts.items()}, **{r: opts[o] for r, o in use.items()}}


def traefik_server(o):
    return frozenset(map(group, o["curves"])) if o["curves"] else model.GO_DEFAULT, "go", o["max"] not in ("VersionTLS10", "VersionTLS11", "VersionTLS12")


def predict_traefik(view, clients):
    return {(("443", n), c): model.outcome(traefik_server(o), x) for n, o in view.items() for c, x in clients.items()}


# ---- live servers
def _run(argv, port, log):
    with open(log, "wb") as f: p = subprocess.Popen(argv, stdout=f, stderr=f, env={**os.environ, "HOME": os.path.dirname(log), "XDG_DATA_HOME": os.path.dirname(log)})
    for _ in range(500):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); return p
        except OSError:
            if p.poll() is not None: raise ValueError("the server exited: " + open(log, errors="replace").read()[-600:])
            time.sleep(0.02)
    p.kill(); raise ValueError("the server did not start")


def _stop(p):
    p.send_signal(signal.SIGTERM)
    try: p.wait(5)
    except subprocess.TimeoutExpired: p.kill(); p.wait()


def measure_caddy(view, clients, binary=None):
    from .guard import measure
    pts = _caddy_points(view); ls = list(dict.fromkeys(l for l, _ in pts)); port = dict(zip(ls, free_ports(len(ls)))); d = tempfile.mkdtemp(prefix="qryptex-"); p = None
    try:
        make_cert(d); t = "{\n admin off\n auto_https off\n persist_config off\n}\n"
        for (l, n), o in pts.items():
            t += "https://%s:%d {\n bind 127.0.0.1\n tls %s/c.pem %s/k.pem {\n%s%s }\n respond ok\n}\n" % (o["host"], port[l], d, d, "  curves %s\n" % " ".join(o["curves"]) if o["curves"] else "", "  protocols tls1.2 %s\n" % o["max"] if o["max"] else "")
        with open(d + "/Caddyfile", "w") as f: f.write(t)
        p = _run([binary or CADDY, "run", "--config", d + "/Caddyfile", "--adapter", "caddyfile"], port[ls[-1]], d + "/log")
        return measure({(l, n): ("127.0.0.1", port[l]) for l, n in pts}, clients)
    finally:
        if p: _stop(p)
        shutil.rmtree(d, ignore_errors=True)


def measure_traefik(view, clients, binary=None):
    import json
    from .guard import measure
    port, = free_ports(1); d = tempfile.mkdtemp(prefix="qryptex-"); p = None; host = {n: "h%d.test" % i for i, n in enumerate(view)}
    try:
        make_cert(d); pair = {"certFile": d + "/c.pem", "keyFile": d + "/k.pem"}
        opt = lambda o: {k: v for k, v in (("curvePreferences", o["curves"]), ("maxVersion", o["max"])) if v}
        with open(d + "/dyn.yml", "w") as f:
            json.dump({"tls": {"certificates": [pair], "stores": {"default": {"defaultCertificate": pair}}, "options": {"o%d" % i: {**opt(o), "minVersion": "VersionTLS12"} for i, o in enumerate(view.values())}},
                       "http": {"routers": {"r%d" % i: {"rule": "Host(`%s`)" % h, "service": "noop@internal", "tls": {"options": "o%d" % i}} for i, h in enumerate(host.values())}}}, f)
        with open(d + "/st.yml", "w") as f:
            json.dump({"global": {"checkNewVersion": False, "sendAnonymousUsage": False}, "entryPoints": {"w": {"address": "127.0.0.1:%d" % port}}, "providers": {"file": {"filename": d + "/dyn.yml", "watch": False}}}, f)
        p = _run([binary or TRAEFIK, "--configFile=" + d + "/st.yml"], port, d + "/log"); time.sleep(1.5)        # routers load just after the port opens
        r = measure({("443", n): ("127.0.0.1", port) for n in view}, clients, sni=lambda t: host[t[1]])
        return r
    finally:
        if p: _stop(p)
        shutil.rmtree(d, ignore_errors=True)
