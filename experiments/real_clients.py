"""Do the real programs see what the synthetic probes saw? Runs them against witness configurations."""
import json, os, re, subprocess, sys, tempfile
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import model, clients
from qryptex.nginx import Nginx, free_ports
src = open(R + "/experiments/capture.py").read().split("def capture")[0]
exec(compile(src.replace("__file__", repr(R + "/experiments/capture.py")), "c", "exec"))
U = "https://127.0.0.1:PORT/"
X = {"OpenSSL 3.5 s_client": (["/opt/ossl35/bin/openssl", "s_client", "-connect", "127.0.0.1:PORT"], o35),
 "OpenSSL 3.0 s_client": (["/usr/bin/openssl", "s_client", "-connect", "127.0.0.1:PORT"], env),
 "curl 8.5 (OpenSSL 3.5)": (["curl", "-sk", U], env), "Go 1.27 crypto/tls": ([W + "/goclient", "PORT"], env),
 "Node 22": (["node", "-e", "require('https').get({host:'127.0.0.1',port:PORT,rejectUnauthorized:false},r=>r.resume()).on('error',()=>{})"], env),
 "Chromium": (["node", "-e", "require('playwright').chromium.launch().then(async b=>{let p=await (await b.newContext({ignoreHTTPSErrors:true})).newPage();await p.goto('%s').catch(()=>{});await b.close()})" % U], env),
 "rustls (default provider)": ([W + "/rustls", "PORT"], env), "Java 25": (["/usr/lib/jvm/java-25-openjdk-amd64/bin/java", W + "/C.java", "PORT"], env)}
if os.environ.get("FIREFOX"): X["Firefox 162"] = ([os.environ["FIREFOX"], U], env)
if os.environ.get("ONLY"): X = {k: v for k, v in X.items() if k == os.environ["ONLY"]}
CONF = ["X25519MLKEM768:X25519:P-256", "X25519:X25519MLKEM768", "X25519/X25519MLKEM768:P-256", "P-384:X25519MLKEM768:X25519", "P-256:X25519MLKEM768",
        "P-384/X25519MLKEM768:X25519", "SecP256r1MLKEM768:X25519:P-384", "SecP384r1MLKEM1024:X25519:P-256", "X25519:P-256:P-384"]
C = clients.default(); rows = []
ports = free_ports(len(CONF) * 2)
body = "ssl_certificate {dir}/c.pem; ssl_certificate_key {dir}/k.pem;\n" + "\n".join(
  "server{listen 127.0.0.1:%d ssl; ssl_ecdh_curve %s; ssl_prefer_server_ciphers %s;}" % (ports[2 * i + o], c, "on" if o else "off") for i, c in enumerate(CONF) for o in (0, 1))
# the error log at info level does not name the group, so relay through a recorder that reads ServerHello
import socket, threading
from qryptex.wire import _recvn, parse_server_hello
def relay(dst):
    l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(8); got = []
    def pump(a, b, rec):
        buf = b""
        try:
            while True:
                d = a.recv(65536)
                if not d: break
                if rec is not None and len(buf) < 4096:
                    buf += d
                b.sendall(d)
        except OSError: pass
        if rec is not None: rec.append(buf)
        for s in (a, b):
            try: s.shutdown(2)
            except OSError: pass
    def run():
        while True:
            try: c, _ = l.accept()
            except OSError: return
            u = socket.create_connection(("127.0.0.1", dst))
            threading.Thread(target=pump, args=(c, u, None), daemon=True).start(); threading.Thread(target=pump, args=(u, c, got), daemon=True).start()
    threading.Thread(target=run, daemon=True).start(); return l, l.getsockname()[1], got
def one(j):
    i, o, name = j; l, p, got = relay(ports[2 * i + o]); cmd, e = X[name]
    try: subprocess.run([x.replace("PORT", str(p)) for x in cmd], env=e, stdin=subprocess.DEVNULL, capture_output=True, timeout=40)
    except subprocess.TimeoutExpired: pass
    import time; time.sleep(.2); l.close()
    g = "no data"
    for b in got:
        if b[:1] == b"\x16": g = parse_server_hello(b[9:9 + int.from_bytes(b[6:9], "big")])["group"]; break
        if b[:1] == b"\x15": g = None
    w = model.select(model.parse_groups(CONF[i]), bool(o), C[name])[0]
    return {"groups": CONF[i], "server_pref": bool(o), "client": name, "real": g, "model": w}
with Nginx(body), ThreadPoolExecutor(6) if False else __import__("concurrent.futures").futures.ThreadPoolExecutor(6) as ex:
    rows = list(ex.map(one, [(i, o, n) for n in X for i in range(len(CONF)) for o in (0, 1)]))
bad = [r for r in rows if r["real"] != r["model"]]
print(len(rows), "real-client handshakes;", len(bad), "disagree with the model"); [print(b) for b in bad[:10]]
if os.environ.get("ONLY"): rows = [r for r in json.load(open(R + "/data/real_clients.json")) if r["client"] != os.environ["ONLY"]] + rows
json.dump(rows, open(R + "/data/real_clients.json", "w"), indent=0)
import collections
for i, c in enumerate(CONF):
    for o in (0, 1): print(c, "pref" if o else "nopref", {r["client"].split()[0]+r["client"].split()[1][:3] if " " in r["client"] else r["client"]: r["real"] for r in rows if r["groups"] == c and r["server_pref"] == bool(o)})
