"""Extract the TLS view of an nginx configuration and replay it on loopback."""
import json, os, re
import crossplane

TLS = ("ssl_protocols", "ssl_ecdh_curve", "ssl_prefer_server_ciphers", "ssl_conf_command")
REPEATABLE = {"ssl_conf_command"}
TEMPLATE = re.compile(r"\{\{|\{%|<%|\$\{|\$[A-Za-z_]|@[A-Za-z_]+@|__[A-Z_]+__|%[A-Za-z_]+%")


class Unusable(Exception):
    pass


def _walk(block, inherited, servers, ctx):
    own = {}
    for d in block:
        if d["directive"] in TLS:
            key = d["directive"]
            if any(TEMPLATE.search(a) for a in d["args"]):
                raise Unusable("template value in " + key)
            if key in REPEATABLE:
                if d["args"] and d["args"][0].lower() in ("groups", "curves"):
                    own.setdefault(key, []).append(d["args"])
            else:
                own[key] = d["args"]
    here = {**inherited, **own}
    if ctx == "server":
        listens = [d["args"] for d in block if d["directive"] == "listen" and d["args"]]
        names = [a for d in block if d["directive"] == "server_name" for a in d["args"]]
        has_tls = (any("ssl" in a[1:] or "quic" in a[1:] for a in listens)
                   or any(d["directive"] in ("ssl_certificate",) for d in block)
                   or any(d["directive"] == "ssl" and d["args"] == ["on"] for d in block) or bool(own))
        if has_tls:
            tl = [a for a in listens if "ssl" in a[1:]] or [a for a in listens if a[0].rsplit(":", 1)[-1] != "80"] or [["443"]]
            servers.append({"listen": sorted({(a[0].replace("[::]:", ""), "default_server" in a or "default" in a) for a in tl
                                              if not a[0].startswith("unix:") and "quic" not in a[1:]}) or [("443", False)],
                            "names": names, "tls": here})
    for d in block:
        if d["directive"] in ("http", "server", "stream") and "block" in d:
            _walk(d["block"], here if d["directive"] != "stream" else {}, servers, d["directive"])
    return here


def extract(path, follow_includes=False):
    """TLS view as a list of servers. A fragment without server blocks becomes one server."""
    try:
        p = crossplane.parse(path, single=not follow_includes, combine=follow_includes, strict=False,
                             check_ctx=False, check_args=False, comments=False)
    except Exception as ex:
        raise Unusable("parse: %s" % type(ex).__name__)
    if p["status"] != "ok":
        err = p["errors"][0]["error"] if p["errors"] else "?"
        raise Unusable("parse: " + str(err)[:80])
    servers = []
    top = _walk(p["config"][0]["parsed"], {}, servers, "main")
    if not servers:
        top = top or _first_http(p["config"][0]["parsed"])
        if top:
            servers = [{"listen": [("443", True)], "names": [], "tls": top}]
    return servers


def _first_http(block):
    for d in block:
        if d["directive"] == "http":
            own = {x["directive"]: x["args"] for x in d["block"] if x["directive"] in TLS and x["directive"] not in REPEATABLE}
            cmds = [x["args"] for x in d["block"] if x["directive"] in REPEATABLE and x["args"][0].lower() in ("groups", "curves")]
            return {**own, **({"ssl_conf_command": cmds} if cmds else {})}
    return {}


def key(view):
    return json.dumps(view, sort_keys=True)


def _sni(n):
    # nginx drops a trailing dot from the client's name, so a server_name ending in one never matches
    if n.startswith("~") or n in ("_", "") or n.endswith(".") or TEMPLATE.search(n):
        return None
    n = n.lstrip(".") if n.startswith(".") else n
    n = n.replace("*", "wild")
    return n if re.fullmatch(r"[A-Za-z0-9._-]{1,253}", n) else None


def _port(listen):
    return listen.rsplit(":", 1)[-1] if ":" in listen else (listen if listen.isdigit() else "443")


def plan(view, alloc):
    """nginx text plus probe targets {(listener, sni): (host, port)}. `alloc()` yields a free port."""
    ports, lines, targets, defaulted = {}, [], {}, set()
    for s in view:
        L = []
        for listen, dflt in s["listen"]:
            pt = _port(listen)
            if pt not in ports:
                ports[pt] = alloc()
            if (pt in {x[0] for x in L}):
                continue
            dflt = dflt and pt not in defaulted
            if dflt:
                defaulted.add(pt)
            L.append((pt, dflt))
        names = sorted({x for x in map(_sni, s["names"]) if x})
        b = ["server {"] + ["  listen 127.0.0.1:%d ssl%s;" % (ports[p], " default_server" if d else "") for p, d in L]
        if names:
            b.append("  server_name %s;" % " ".join(names))
        for k, v in s["tls"].items():
            for args in (v if k in REPEATABLE else [v]):
                b.append("  %s %s;" % (k, " ".join(json.dumps(a) for a in args)))
        lines.append("\n".join(b + ["}"]))
        for p, _ in L:
            targets[(p, None)] = ("127.0.0.1", ports[p])
            for n in names:
                targets[(p, n)] = ("127.0.0.1", ports[p])
    return "\n".join(lines), targets
