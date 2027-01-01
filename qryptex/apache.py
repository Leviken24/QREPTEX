"""Apache httpd (mod_ssl) support: read virtual hosts, replay them, and predict them.

Checked against live Apache 2.4.69 by experiments/validate_apache.py. For a name that is not the first virtual host of its address:
  groups      come from the FIRST virtual host, whatever the matching one says
  protocols   come from the matching one, or from the first if neither it nor the main server sets SSLProtocol
  preference  is on if either of the two turns SSLHonorCipherOrder on
"""
import fnmatch, glob, os, re, shlex, shutil, signal, socket, subprocess, tempfile, time
from . import model
from .nginx import free_ports, make_cert
from .view import Unusable

HTTPD = os.environ.get("QRYPTEX_HTTPD", "httpd")
ALL = ["tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"]
START = re.compile(r"^\s*(<VirtualHost\b|SSL(Engine|Protocol|CipherSuite|HonorCipherOrder|OpenSSLConfCmd|CertificateFile)\s)", re.I | re.M)


def looks_like(text):
    return bool(START.search(text))


def protocols(args):
    """SSLProtocol arguments -> the set of versions, as mod_ssl reads them."""
    on = set()
    for a in args:
        sign, w = (a[0], a[1:].lower()) if a[0] in "+-" else ("", a.lower())
        this = set(ALL) if w == "all" else {w} if w in ALL + ["sslv3"] else set() if w == "sslv2" else None
        if this is None:
            raise Unusable("unknown protocol %r" % a)
        on = on - this if sign == "-" else on | this if sign == "+" else this
    return on


def _lines(text):
    buf = ""
    for raw in text.split("\n"):
        if raw.endswith("\\"):
            buf += raw[:-1]; continue
        l = (buf + raw).strip(); buf = ""
        if l and not l.startswith("#"):
            yield l


def _words(l):
    try:
        x = shlex.shlex(l, posix=True); x.whitespace_split = True; x.commenters = ""; x.escape = ""
        return list(x)
    except ValueError:
        raise Unusable("parse: unbalanced quotes")


def extract(path):
    with open(path, errors="replace") as f:
        return parse(f.read())


def parse(text):
    base, hosts, stack, cur = {}, [], [], None
    for l in _lines(text):
        if l.startswith("</"):
            tag = l[2:].rstrip("> ").lower()
            if not stack or stack[-1][0] != tag:
                raise Unusable("parse: </%s> without its start" % tag)
            stack.pop()
            if tag == "virtualhost":
                cur = None
            continue
        if l.startswith("<"):
            m = re.match(r"<(\S+?)(?:\s+(.*?))?\s*>$", l)
            if not m:
                raise Unusable("parse: " + l[:40])
            tag, arg = m.group(1).lower(), (m.group(2) or "").strip()
            stack.append((tag, arg.strip('"').lower()))
            if tag == "virtualhost":
                if cur is not None:
                    raise Unusable("parse: nested VirtualHost")
                cur = {"listen": arg.replace('"', "").split(), "names": []}; hosts.append(cur)
            continue
        w = _words(l)
        if not w:
            continue
        d, a = w[0].lower(), w[1:]
        if d in ("servername", "serveralias") and cur is not None and a:
            cur["names"] += [re.sub(r"^[a-z]+://", "", x.lower()).split(":")[0] if d == "servername" else x.lower() for x in a]
        if d in ("use", "sslpolicy"):
            raise Unusable("%s is not supported" % w[0])
        if d not in ("sslengine", "sslprotocol", "sslhonorcipherorder", "sslopensslconfcmd", "sslcertificatefile") or not a:
            continue
        for tag, arg in stack:
            if tag in ("ifdefine", "ifversion", "if", "macro", "iffile", "ifdirective", "ifsection") or (tag == "ifmodule" and arg not in ("mod_ssl.c", "ssl_module")):
                raise Unusable("%s inside <%s> is not supported" % (w[0], tag))
        if any("${" in x or "{{" in x or "{%" in x or "<%" in x for x in a) and d != "sslcertificatefile":
            raise Unusable("template value in " + w[0])
        o = base if cur is None else cur
        if d == "sslengine":
            o["engine"] = a[0].lower() != "off"
        elif d == "sslprotocol":
            o["protocol"] = sorted(protocols(a))
        elif d == "sslhonorcipherorder":
            o["pref"] = a[0].lower() == "on"
        elif d == "sslcertificatefile":
            o["cert"] = True
        elif len(a) > 1:
            k = a[0].lower()
            if k in ("groups", "curves"):
                o["groups"] = a[1]
            elif k in ("protocol", "minprotocol", "maxprotocol", "options"):
                raise Unusable("SSLOpenSSLConfCmd %s is not supported" % a[0])
    if stack:
        raise Unusable("parse: <%s> is never closed" % stack[-1][0])
    keys = ("groups", "protocol", "pref")
    out = []
    for h in hosts:
        on = h.get("engine", base.get("engine"))
        ls = [_addr(x) for x in h["listen"]]
        if on is False or (on is None and not (any(x.endswith("443") for x in ls) or h.get("cert") or any(k in h for k in keys))):
            continue
        out.append({"listen": ls, "names": h["names"], **{k: h.get(k, base.get(k)) for k in keys}})
    if not out and not hosts and any(k in base for k in keys):
        out = [{"listen": ["443"], "names": [], **{k: base.get(k) for k in keys}}]
    return out


def _addr(x):
    host, _, port = x.rpartition(":") if re.search(r":\d+$", x) else (x, "", "443")
    return port if host in ("*", "_default_", "", "[::]", "0.0.0.0") else "%s:%s" % (host, port)


def _probe_name(n):
    n = n.replace("*", "wild").replace("?", "x")
    return n if re.fullmatch(r"[a-z0-9._-]{1,253}", n) and not n.endswith(".") else None


def endpoints(view):
    """{(listener, name): (first host, matching host)}"""
    by, out = {}, {}
    for h in view:
        for l in dict.fromkeys(h["listen"]):
            by.setdefault(l, []).append(h)
    for l, hs in by.items():
        out[(l, None)] = (hs[0], hs[0])
        for n in dict.fromkeys(filter(None, (_probe_name(x) for h in hs for x in h["names"]))):
            out[(l, n)] = (hs[0], next((h for h in hs if any(x == n or (set(x) & set("*?") and fnmatch.fnmatchcase(n, x.replace("[", "[[]"))) for x in h["names"])), hs[0]))
    return out


def server(first, host):
    proto = host["protocol"] if host["protocol"] is not None else first["protocol"]
    return model.parse_groups(first["groups"]), bool(first["pref"] or host["pref"]), proto is None or "tlsv1.3" in proto


def predict(view, clients):
    for h in view:
        model.parse_groups(h["groups"])      # Apache refuses to start on a bad list anywhere
    return {(k, c): model.outcome(server(*v), x) for k, v in endpoints(view).items() for c, x in clients.items()}


def _modules(binary):
    """LoadModule lines for builds that do not have what we need compiled in."""
    have = subprocess.run([binary, "-l"], capture_output=True, text=True).stdout
    if "mod_ssl.c" in have:
        return ""
    v = subprocess.run([binary, "-V"], capture_output=True, text=True).stdout
    root = re.search(r'HTTPD_ROOT="(.*?)"', v)
    dirs = [os.path.join(root.group(1), "modules")] if root else []
    dirs += ["/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules", "/usr/local/apache2/modules"]
    d = next((x for x in dirs if glob.glob(x + "/mod_ssl.so")), None)
    if not d:
        raise ValueError("this Apache has no mod_ssl")
    need = ["unixd", "authz_core", "socache_shmcb", "ssl"]
    if not re.search(r"^\s*(event|worker|prefork)\.c", have, re.M):
        need.insert(0, next(m for m in ("mpm_event", "mpm_worker", "mpm_prefork") if os.path.exists("%s/mod_%s.so" % (d, m))))
    return "".join("LoadModule %s_module %s/mod_%s.so\n" % (m, d, m) for m in need if os.path.exists("%s/mod_%s.so" % (d, m)) and "mod_%s.c" % m not in have)


def measure_view(view, clients, binary=None):
    from .guard import measure
    binary = binary or HTTPD; ls = list(dict.fromkeys(l for h in view for l in h["listen"])); port = dict(zip(ls, free_ports(len(ls))))
    d = tempfile.mkdtemp(prefix="qryptex-")
    try:
        make_cert(d)
        cert = "SSLCertificateFile %s/c.pem\nSSLCertificateKeyFile %s/k.pem\n" % (d, d)
        t = "%sServerRoot %s\nPidFile %s/pid\nErrorLog %s/err\nServerName localhost\n" % (_modules(binary), d, d, d)
        if os.getuid() == 0:
            t += "User daemon\nGroup daemon\n"; os.chmod(d, 0o755)
        t += "".join("Listen 127.0.0.1:%d https\n" % p for p in port.values())
        for h in view:
            t += "<VirtualHost %s>\nSSLEngine on\n%s" % (" ".join("127.0.0.1:%d" % port[l] for l in dict.fromkeys(h["listen"])), cert)
            names = [n for n in h["names"] if re.fullmatch(r"[a-z0-9._*?-]+", n)]
            t += "ServerName %s\n" % next((n for n in names if not set(n) & set("*?")), "unnamed.invalid") + "".join("ServerAlias %s\n" % n for n in names)
            if h["groups"] is not None: t += 'SSLOpenSSLConfCmd Groups "%s"\n' % h["groups"]
            if h["protocol"] is not None: t += "SSLProtocol -all %s\n" % " ".join("+" + p for p in h["protocol"] if p != "sslv3")
            if h["pref"] is not None: t += "SSLHonorCipherOrder %s\n" % ("on" if h["pref"] else "off")
            t += "</VirtualHost>\n"
        with open(d + "/h.conf", "w") as f:
            f.write(t)
        r = subprocess.run([binary, "-t", "-f", d + "/h.conf"], capture_output=True, text=True)
        if r.returncode:
            raise ValueError(r.stderr.strip()[-600:])
        p = subprocess.Popen([binary, "-DFOREGROUND", "-f", d + "/h.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(300):
                try:
                    socket.create_connection(("127.0.0.1", port[ls[-1]]), 1).close(); break
                except OSError:
                    if p.poll() is not None:
                        raise ValueError("Apache exited: " + (open(d + "/err").read()[-600:] if os.path.exists(d + "/err") else ""))
                    time.sleep(0.02)
            return measure({(l, n): ("127.0.0.1", port[l]) for l, n in endpoints(view)}, clients)
        finally:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(8)
            except subprocess.TimeoutExpired:
                p.kill(); p.wait()
    finally:
        shutil.rmtree(d, ignore_errors=True)
