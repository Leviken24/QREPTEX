"""Record the ClientHello of real, locally run TLS clients."""
import json, os, socket, subprocess, sys, threading, tempfile, shutil
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qryptex.wire import read_handshake, parse_client_hello
W = os.environ.get("WORK", "/home/user/src/clients"); os.makedirs(W, exist_ok=True)
env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower() and k != "JAVA_TOOL_OPTIONS"}
o35 = dict(env, LD_LIBRARY_PATH="/opt/ossl35/lib")

def capture(cmd, e=env):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8); srv.settimeout(40)
    port = srv.getsockname()[1]
    p = subprocess.Popen([c.replace("PORT", str(port)) for c in cmd], env=e,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        while True:
            s, _ = srv.accept(); s.settimeout(10)
            try:
                t, b = read_handshake(s)
                if t == 1: return parse_client_hello(b)
            except (EOFError, ValueError, OSError): pass
            finally: s.close()
    except socket.timeout:
        p.kill(); return {"error": p.stdout.read().decode()[-400:]}
    finally:
        srv.close(); p.kill()

U = "https://127.0.0.1:PORT/"
open(W + "/C.java", "w").write('import javax.net.ssl.*;public class C{public static void main(String[] a)throws Exception{SSLSocket s=(SSLSocket)SSLSocketFactory.getDefault().createSocket("127.0.0.1",Integer.parseInt(a[0]));s.startHandshake();}}')
os.makedirs(W + "/go", exist_ok=True)
open(W + "/go/main.go", "w").write('package main\nimport ("crypto/tls";"os")\nfunc main(){tls.Dial("tcp","127.0.0.1:"+os.Args[1],&tls.Config{InsecureSkipVerify:true})}\n')
subprocess.run("cd %s/go && (test -f go.mod || go mod init c) && go build -o ../goclient ." % W, shell=True, check=True, capture_output=True)
T = [("OpenSSL 3.5 s_client", ["/opt/ossl35/bin/openssl", "s_client", "-connect", "127.0.0.1:PORT"], o35),
     ("OpenSSL 3.0 s_client", ["/usr/bin/openssl", "s_client", "-connect", "127.0.0.1:PORT"]),
     ("curl 8.5 (OpenSSL 3.5)", ["curl", "-sk", U]),
     ("Python 3.13 (OpenSSL 3.5)", ["python3", "-c", "import ssl,urllib.request as u;u.urlopen('%s',context=ssl._create_unverified_context())" % U]),
     ("Node 22", ["node", "-e", "require('https').get({host:'127.0.0.1',port:PORT,rejectUnauthorized:false}).on('error',()=>{})"]),
     ("Go 1.27 crypto/tls", [W + "/goclient", "PORT"]),
     ("Go 1.27 tlsmlkem=0", [W + "/goclient", "PORT"], dict(env, GODEBUG="tlsmlkem=0")),
     ("Java " + os.environ.get("JV", "21"), ["java", W + "/C.java", "PORT"]),
     ("Chromium", ["node", "-e", "require('playwright').chromium.launch().then(async b=>{let p=await (await b.newContext({ignoreHTTPSErrors:true})).newPage();await p.goto('%s').catch(()=>{});await b.close()})" % U])]
for j in [x for x in os.environ.get("JAVAS", "").split(",") if x]:
    T.append(("Java " + j.split("-")[1], ["/usr/lib/jvm/%s/bin/java" % j, W + "/C.java", "PORT"]))
if os.environ.get("FIREFOX"): T.append(("Firefox 162", [os.environ["FIREFOX"], U]))   # command that opens one URL headless
if shutil.which("gnutls-cli"): T.append(("GnuTLS 3.8.3", ["gnutls-cli", "--insecure", "-p", "PORT", "127.0.0.1"]))
if os.path.exists(W + "/rustls"): T.append(("rustls (default provider)", [W + "/rustls", "PORT"]))
out = {}
for t in T:
    out[t[0]] = capture(*t[1:]); print(t[0], json.dumps(out[t[0]]))
json.dump(out, open(os.path.join(os.path.dirname(__file__), "../qryptex/data/captured_clients.json"), "w"), indent=1)
