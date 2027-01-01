"""Find and repair the lines that cost clients post-quantum key exchange in the files as they are now."""
import os, re
from . import clients as C, formats, goservers, model, view
from .wire import PQ

HYBRID, CLASSICAL = "X25519MLKEM768", ["X25519", "P-256", "P-384"]
LIST = {formats.NGINX: re.compile(r"(?P<pre>(?:^|[\s;{])(?:ssl_ecdh_curve|ssl_conf_command\s+(?:groups|curves))\s+)(?P<q>[\"']?)(?P<v>[^\"';\s]+)(?P=q)(?=\s*;)", re.I),
        formats.HAPROXY: re.compile(r"(?P<pre>(?:^\s*ssl-default-bind-curves|\s(?:curves|ecdhe))\s+)(?P<q>[\"']?)(?P<v>[^\"'\s]+)(?P=q)"),
        formats.APACHE: re.compile(r"(?P<pre>^\s*SSLOpenSSLConfCmd\s+\"?(?:groups|curves)\"?\s+)(?P<q>[\"']?)(?P<v>[^\"'\s]+)(?P=q)", re.I)}
PROTO = {formats.NGINX: re.compile(r"(?P<pre>(?:^|[\s;{])ssl_protocols\s+)(?P<v>[^;#]+?)(?=\s*;)"),
         formats.APACHE: re.compile(r"(?P<pre>^\s*SSLProtocol\s+)(?P<v>.+?)(?=\s*$)", re.I)}
PREF = {formats.NGINX: re.compile(r"(?:^|[\s;{])ssl_prefer_server_ciphers\s+on\s*;", re.I | re.M), formats.APACHE: re.compile(r"^\s*SSLHonorCipherOrder\s+on\b", re.I | re.M)}
HA_OFF = re.compile(r"\s+(?:no-tlsv13|force-tlsv1[012]|ssl-max-ver\s+TLSv1\.[012])(?=\s|$)")
GO_LIST = {formats.CADDY: re.compile(r"(?P<pre>^\s*curves\s+)(?P<v>[^#]+?)(?=\s*(?:#|$))"),
           formats.TRAEFIK: re.compile(r"(?P<pre>^\s*(?:-\s+)?[\"']?curvePreferences[\"']?\s*[:=]\s*\[)(?P<v>[^\]#]*)(?=\])")}
GO_MAX = {formats.CADDY: re.compile(r"(?P<pre>^\s*protocols\s+tls1\.2\s+)(?P<v>tls1\.2)\b"), formats.TRAEFIK: re.compile(r"(?P<pre>^\s*(?:-\s+)?maxVersion\s*[:=]\s*[\"']?)(?P<v>VersionTLS1[012])\b")}
ITEM = re.compile(r"^(?P<in>\s*)-\s+(?P<q>[\"']?)(?P<v>[\w-]+)(?P=q)\s*(?:#.*)?$")
NAME = re.compile(r"(\.(conf|cfg|vhost|nginx|ya?ml|toml|caddyfile)$)|caddyfile|nginx|haproxy|apache|httpd|sites-(available|enabled)", re.I)
HINT = re.compile(r"ssl_(ecdh_curve|protocols|certificate|conf_command)|listen\s+\S*443|\bbind\b.*\bssl\b|ssl-default-bind|SSLEngine|SSLProtocol|SSLOpenSSLConfCmd|SSLCertificateFile|curvePreferences|VersionTLS1|kind:\s*TLSOption|^\s*curves\s+\w|^\s*protocols\s+tls1|^\s*tls\s+\S+[^;]*$", re.I | re.M)
SKIP = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__"}


def safe_list(value):
    """The same groups, with the hybrid alone in the first tuple. Classical choices are kept as written."""
    names = [t for t in re.split(r"[:/]", value) if t]
    known = [(t, model.ALIAS.get(t.lstrip("?*").lower())) for t in names]
    old = [t for t, g in known if g and g not in PQ] or CLASSICAL
    extra = [t.lstrip("?*") for t, g in known if g in PQ and g != HYBRID]
    return "/".join([HYBRID] + ([":".join(extra)] if extra else []) + [":".join(t.lstrip("?*") for t in old)])


def _quiet(line, k):
    """Blank out comments without moving anything."""
    if k == formats.APACHE:
        return "" if line.lstrip().startswith("#") else line
    return re.sub(r"(^|\s)#.*", lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), line)


def check_go(text, k):
    """Caddy and Traefik: order does not matter, so only what is in the list and the highest TLS version count."""
    lines = text.split("\n"); quiet = [re.sub(r"(^|\s)#.*", lambda m: m.group(1) + " " * (len(m.group(0)) - len(m.group(1))), l) for l in lines]; out = []
    def judge(i, names, fixed):
        try: gs = frozenset(map(goservers.group, names))
        except ValueError as ex: out.append({"line": i + 1, "level": "error", "problem": "the server rejects this list: %s" % ex, "fixed": None}); return
        if k == formats.CADDY and not set(names) <= goservers.CADDY_CURVES: out.append({"line": i + 1, "level": "error", "problem": "Caddy rejects this list: it does not know %s" % ", ".join(sorted(set(names) - goservers.CADDY_CURVES)), "fixed": None}); return
        lost = [n for n, c in C.default().items() if set(c["groups"]) & PQ and model.outcome((gs, "go", True), c) != "pq"]
        if not gs & PQ: out.append({"line": i + 1, "level": "error", "problem": "no quantum-safe group in this list, and the list replaces a default that has one", "fixed": fixed})
        elif lost: out.append({"line": i + 1, "level": "error", "problem": "the list leaves %d clients with an older group or none: %s" % (len(lost), ", ".join(lost[:4]) + ("..." if len(lost) > 4 else "")), "fixed": fixed})
        elif gs <= PQ: out.append({"line": i + 1, "level": "warning", "problem": "clients without a quantum-safe group cannot connect at all", "fixed": None})
    for i, l in enumerate(quiet):
        m = GO_LIST[k].search(l)
        if m and not goservers.HOLE.search(m.group("v")):
            v = m.group("v")
            if k == formats.CADDY: names = v.split(); add = "x25519mlkem768 "
            else:
                raw = [x.strip() for x in v.split(",") if x.strip()]; names = [x.strip("\"'") for x in raw]; q = raw[0][0] if raw and raw[0][0] in "\"'" else ""; add = q + "X25519MLKEM768" + q + ", "
            if names: judge(i, names, lines[i][:m.start("v")] + add + lines[i][m.start("v"):])
        elif k == formats.TRAEFIK and re.match(r"^\s*(?:-\s+)?[\"']?curvePreferences[\"']?\s*:\s*$", l):
            j = i + 1; items = []
            while j < len(quiet) and (not quiet[j].strip() or ITEM.match(quiet[j])):
                if quiet[j].strip(): items.append((j, ITEM.match(quiet[j])))
                j += 1
            if items and not goservers.HOLE.search(text):
                f = items[0][1]; judge(i, [m.group("v") for _, m in items], lines[i].rstrip("\r") + "\n" + f.group("in") + "- " + f.group("q") + "X25519MLKEM768" + f.group("q") + ("\r" if lines[i].endswith("\r") else ""))
        m = GO_MAX[k].search(l)
        if m: out.append({"line": i + 1, "level": "error", "problem": "TLS 1.3 is switched off, and quantum-safe groups need it", "fixed": lines[i][:m.start("v")] + m.group("v")[:-1] + "3" + lines[i][m.end("v"):]})
    return out


def check_text(text, k):
    """[{line, level, problem, fixed}] where `fixed` is the repaired line."""
    if k in GO_LIST: return check_go(text, k)
    lines = text.split("\n"); out = []; quiet = [_quiet(l, k) for l in lines]; body = "\n".join(quiet)
    pref = "prefer-client-ciphers" not in body if k == formats.HAPROXY else bool(PREF[k].search(body))
    capable = {n: c for n, c in C.default().items() if set(c["groups"]) & PQ}; retry = C.documented()
    def add(i, level, problem, fixed):
        out.append({"line": i + 1, "level": level, "problem": problem, "fixed": fixed})
    for i, l in enumerate(quiet):
        fixed = lines[i]; found = []
        m = LIST[k].search(l)
        if m and not view.TEMPLATE.search(m.group("v")) and m.group("v").lower() != "auto":
            try: tup = model.parse_groups(m.group("v"))
            except ValueError as ex: tup = None; found.append(("error", "OpenSSL 3.5 rejects this list: %s" % ex, False))
            if tup:
                flat = {g for t in tup for g in t}; srv = (tup, pref, True)
                lost = [n for n, c in capable.items() if model.outcome(srv, c) != "pq"]
                if not flat & PQ: found.append(("error", "no quantum-safe group in this list, and the list replaces a default that has one", True))
                elif lost: found.append(("error", "the order gives %d of %d clients an older group: %s" % (len(lost), len(capable), ", ".join(lost[:4]) + ("..." if len(lost) > 4 else "")), True))
                elif any(model.outcome(srv, c) != "pq" for c in retry.values()): found.append(("warning", "clients that first send only an X25519 key keep the older group, as Cloudflare does by its documentation", True))
                if flat <= PQ: found.append(("warning", "clients without a quantum-safe group cannot connect at all", True))
                if any(f[2] for f in found): fixed = fixed[:m.start("v")] + safe_list(m.group("v")) + fixed[m.end("v"):]
        if k == formats.HAPROXY:
            w = l.split()
            if w and (w[0] in ("bind", "ssl-default-bind-options")) and HA_OFF.search(l) and not re.search(r"ssl-max-ver\s+TLSv1\.3\b.*$", l[HA_OFF.search(l).end():]):
                found.append(("error", "TLS 1.3 is switched off, and quantum-safe groups need it", True)); fixed = HA_OFF.sub("", fixed)
        else:
            m = PROTO[k].search(l)
            if m and not view.TEMPLATE.search(m.group("v")):
                from .apache import protocols
                try: ok = "tlsv1.3" in (protocols(m.group("v").split()) if k == formats.APACHE else m.group("v").lower().split())
                except ValueError: ok = True
                except view.Unusable: ok = True
                if not ok:
                    found.append(("error", "TLS 1.3 is switched off, and quantum-safe groups need it", True))
                    at = PROTO[k].search(_quiet(fixed, k)).end("v"); fixed = fixed[:at] + (" +TLSv1.3" if k == formats.APACHE else " TLSv1.3") + fixed[at:]
        for level, problem, can in found:
            add(i, level, problem, fixed if can and fixed != lines[i] else None)
    return out


def candidates(root):
    if os.path.isfile(root):
        yield root; return
    for d, ds, fs in os.walk(root):
        ds[:] = sorted(x for x in ds if x not in SKIP)
        for f in sorted(fs):
            p = os.path.join(d, f)
            if NAME.search(os.path.relpath(p, root)) and not os.path.islink(p) and os.path.getsize(p) < 2_000_000 and is_config(p):
                yield p


def is_config(p):
    try:
        with open(p, errors="strict") as f:
            return bool(HINT.search(f.read()))
    except (OSError, UnicodeDecodeError):
        return False


def scan(root):
    """(files read, findings, undecided) for a file or a folder."""
    n, out, skipped = 0, [], []
    for p in candidates(root):
        k = formats.kind(p); n += 1
        with open(p, newline="") as f:
            out += [{"file": p, "server": k, **r} for r in check_text(f.read(), k)]
        try: formats.extract(k, p, False)
        except (view.Unusable, ValueError) as ex: skipped.append({"file": p, "reason": str(ex)})
    return n, out, skipped


def fixed_text(text, k):
    lines = text.split("\n")
    for _ in range(4):        # a line can hold more than one problem
        todo = {r["line"]: r["fixed"] for r in check_text("\n".join(lines), k) if r["fixed"]}
        if not todo: break
        for i, l in todo.items(): lines[i - 1] = l
        lines = "\n".join(lines).split("\n")          # a repair can add a line
    return "\n".join(lines)
