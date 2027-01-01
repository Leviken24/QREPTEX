"""The demo page's JavaScript must give the same answers as the Python tool."""
import json, os, random, shutil, subprocess
import pytest
from qryptex import clients, formats, view
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs node")
JS = """const fs=require('fs');(0,eval)(fs.readFileSync(process.argv[1]+'/docs/clients.js','utf8')+fs.readFileSync(process.argv[1]+'/docs/qryptex.js','utf8'));
const out=JSON.parse(fs.readFileSync(0)).map(t=>{try{const r={};for(const [k,s] of Qryptex.endpoints(t).map)for(const c in CLIENTS)r[k+c]=Qryptex.outcome(s,CLIENTS[c]);return r}catch(e){if(!(e instanceof Qryptex.Unusable))throw e;return null}});
console.log(JSON.stringify(out))"""


def python(path):
    c = {**clients.everyone(), **clients.documented()}
    try:
        k = formats.kind(path); v = formats.extract(k, path)
        if not v: return None
        p = formats.predict(k, v, c)
    except (view.Unusable, ValueError): return None
    return {json.dumps([k[0], k[1]], separators=(",", ":")) + n: o for (k, n), o in p.items()}


def texts():
    rnd = random.Random(3); G = ["X25519MLKEM768", "SecP256r1MLKEM768", "secp384r1mlkem1024", "X25519", "prime256v1", "P-384", "?nope", "nope", "secp521r1", "*X448"]
    def lst():
        g = rnd.sample(G[:6] * 3 + G[6:], rnd.randint(1, 5)); return "".join(x + rnd.choice("::/") for x in g)[:-1]
    def tls():
        o = []
        if rnd.random() < .6: o.append("ssl_ecdh_curve %s;" % rnd.choice([lst(), '"%s"' % lst(), "auto"]))
        if rnd.random() < .3: o.append("ssl_conf_command %s %s;" % (rnd.choice(["Groups", "curves", "Options"]), lst()))
        if rnd.random() < .4: o.append("ssl_prefer_server_ciphers %s;" % rnd.choice(["on", "off"]))
        if rnd.random() < .4: o.append("ssl_protocols %s;" % rnd.choice(["TLSv1.2", "TLSv1.2 TLSv1.3", "TLSV1.3", "TLSv1.2 # TLSv1.3\n"]))
        return " ".join(o)
    for _ in range(700):
        s = "".join("server { listen %s%s; %s server_name %s; %s location / { return 200 'a;b}'; } }\n" % (rnd.choice(["443 ssl", "[::]:443 ssl", "8443 ssl http2", "127.0.0.1:443 ssl", "443", "80"]),
            rnd.choice(["", "", " default_server"]), rnd.choice(["", "listen [::]:443 ssl;"]), rnd.choice(["a.test", ".b.test *.c.test", "_", "www.", "~^x", '"q.test"']), tls()) for _ in range(rnd.randint(1, 3)))
        yield rnd.choice(["http { %s %s }" % (tls(), s), tls() + "\n" + s, tls(), "http { %s }" % tls()])
    def opt():
        return " ".join(rnd.sample(["curves " + lst(), "ecdhe " + lst(), "ssl-min-ver TLSv1.2", "ssl-max-ver TLSv1.2", "ssl-max-ver TLSv1.3", "force-tlsv12", "force-tlsv13", "no-tlsv13", "prefer-client-ciphers", "alpn h2", "crt-list /l"][:10 + (rnd.random() < .1)], rnd.randint(0, 3)))
    for _ in range(500):
        yield "global\n  ssl-default-bind-options %s # x\n%sfrontend f\n  bind :443%s ssl crt '/a b.pem' %s\n  bind :80\nlisten g\n  bind *:%s ssl crt /x %s\n" % (
            opt(), rnd.choice(["", "  ssl-default-bind-curves %s\n" % lst()]), rnd.choice(["", ",:8443"]), opt(), rnd.choice(["443", "9443"]), opt())
    def ap():
        return "\n".join(rnd.sample(["SSLOpenSSLConfCmd %s %s" % (rnd.choice(["Groups", "curves", '"Groups"', "MaxProtocol", "Options"][:3 + 2 * (rnd.random() < .05)]), rnd.choice([lst(), '"%s"' % lst()])), "SSLProtocol " + rnd.choice(["all", "all -TLSv1.3", "TLSv1.2", "-all +TLSv1.2 +tlsv1.3", "-all +TLSv1.2", "all -SSLv3", "+TLSv1.3"]),
            "SSLHonorCipherOrder " + rnd.choice(["on", "off"]), "# SSLProtocol TLSv1.2", "SSLEngine " + rnd.choice(["on", "on", "on", "off"]), "SSLCertificateFile \\\n /x"], rnd.randint(0, 4)))
    for _ in range(600):
        t = ap() + "\n" + "".join("<VirtualHost %s>\n ServerName %s\n ServerAlias %s\n%s\n</VirtualHost>\n" % (rnd.choice(["*:443", '"*:443"', "_default_:443", "*:80", "1.2.3.4:443 *:8443", "[::]:443"]),
            rnd.choice(["a.test", "https://b.test:443", "C.test"]), rnd.choice(["x.test *.w.test", "a?.test", "a.w.test"]), ap()) for _ in range(rnd.randint(0, 3)))
        yield rnd.choice([t, t, "<IfModule mod_ssl.c>\n%s\n</IfModule>" % t, "<IfDefine X>\n%s\n</IfDefine>" % t])


def test_demo_matches_the_tool(tmp_path):
    T = list(texts()) + ["", "server {", "events {}", "http { server { listen 443 ssl; ssl_ecdh_curve ${X}; } }", "global\n.if x\n"]
    want = []
    for i, t in enumerate(T):
        p = tmp_path / str(i); p.write_text(t); want.append(python(str(p)))
    got = json.loads(subprocess.run(["node", "-e", JS, ROOT], input=json.dumps(T), capture_output=True, text=True, check=True).stdout)
    bad = [(t, w, g) for t, w, g in zip(T, want, got) if w != g]
    assert sum(w is not None for w in want) > 1000
    assert not bad, (len(bad), bad[0][0], str(bad[0][1])[:300], str(bad[0][2])[:300])


def test_clients_file_is_current():
    s = open(ROOT + "/docs/clients.js").read()
    assert json.loads(s[s.index("var CLIENTS = ") + 14:s.rindex(";")]) == {**clients.everyone(), **clients.documented()}
