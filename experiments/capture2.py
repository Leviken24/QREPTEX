"""Record clients whose group list was configured away from the default (documented settings)."""
import json, os, sys
sys.argv = sys.argv[:1]
import importlib.util, subprocess
here = os.path.dirname(os.path.abspath(__file__))
src = open(here + "/capture.py").read().split("T = [")[0]
exec(compile(src.replace("__file__", repr(here + "/capture.py")), "cap", "exec"))
go = W + "/gocfg"; os.makedirs(go, exist_ok=True)
open(go + "/main.go", "w").write('''package main
import ("crypto/tls";"os")
func main(){m:=map[string][]tls.CurveID{"fips384":{tls.SecP384r1MLKEM1024,tls.CurveP384},"fips256":{tls.SecP256r1MLKEM768,tls.CurveP256},"x":{tls.X25519MLKEM768,tls.X25519}}
tls.Dial("tcp","127.0.0.1:"+os.Args[1],&tls.Config{InsecureSkipVerify:true,CurvePreferences:m[os.Args[2]]})}''')
subprocess.run("cd %s && (test -f go.mod || go mod init c) && go build -o ../gocfgbin ." % go, shell=True, check=True, capture_output=True)
s = ["/opt/ossl35/bin/openssl", "s_client", "-connect", "127.0.0.1:PORT", "-groups"]
T = {"OpenSSL retry (X25519 share only)": s + ["*X25519:X25519MLKEM768"],
     "OpenSSL classical-first": s + ["*X25519:*X25519MLKEM768"],
     "OpenSSL hybrid-only": s + ["X25519MLKEM768"],
     "OpenSSL P-256 share, hybrid by retry": s + ["*P-256:X25519:X25519MLKEM768"],
     "Go CNSA (P-384 hybrid)": [W + "/gocfgbin", "PORT", "fips384"],
     "Go FIPS (P-256 hybrid)": [W + "/gocfgbin", "PORT", "fips256"],
     "Go X25519 family only": [W + "/gocfgbin", "PORT", "x"]}
out = {k: capture(v, o35) for k, v in T.items()}
for k, v in out.items(): print(k, json.dumps(v))
json.dump(out, open(here + "/../qryptex/data/configured_clients.json", "w"), indent=1)
