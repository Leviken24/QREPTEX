import json, subprocess, sys, time, os
Q = ['ssl_ecdh_curve extension:conf', 'ssl_ecdh_curve filename:nginx.conf', 'ssl_ecdh_curve X25519MLKEM768 extension:conf',
     'ssl_ecdh_curve MLKEM768', 'ssl_ecdh_curve secp384r1 extension:conf', 'ssl_ecdh_curve X25519 extension:conf',
     'ssl_ecdh_curve auto extension:conf', 'ssl_ecdh_curve prime256v1 extension:conf', 'ssl_conf_command Groups extension:conf',
     'ssl_conf_command Curves extension:conf', 'ssl_ecdh_curve SecP256r1MLKEM768', 'ssl_ecdh_curve SecP384r1MLKEM1024', 'ssl_ecdh_curve path:sites-available',
     'ssl_ecdh_curve path:snippets', 'ssl_ecdh_curve path:conf.d']
if len(sys.argv) > 1:   # nginx-general | haproxy-group | haproxy-general
    Q = {"nginx-general": ['ssl_certificate listen 443 filename:nginx.conf', 'ssl_certificate listen 443 filename:default.conf', 'ssl_certificate listen 443 path:sites-available', 'ssl_certificate listen 443 path:sites-enabled',
                           'ssl_certificate listen 443 path:conf.d extension:conf', 'ssl_certificate listen 443 path:nginx extension:conf', 'ssl_certificate server_name proxy_pass extension:conf', 'ssl_certificate server_name fastcgi_pass extension:conf',
                           'ssl_certificate server_name root index extension:conf', 'ssl_protocols filename:nginx.conf', 'ssl_protocols TLSv1.3 extension:conf', 'ssl_protocols TLSv1.1 extension:conf',
                           'ssl_certificate letsencrypt extension:conf', 'ssl_certificate http2 extension:conf', 'ssl_certificate upstream extension:conf'],
         "haproxy-group": ['ssl-default-bind-curves extension:cfg', 'ssl-default-bind-curves filename:haproxy.cfg', 'bind ssl crt curves filename:haproxy.cfg', 'bind ssl crt ecdhe extension:cfg',
                           'bind ssl crt curves extension:cfg', 'ssl-default-bind-curves X25519MLKEM768', 'ssl-default-bind-curves extension:conf'],
         "haproxy-general": ['bind ssl crt filename:haproxy.cfg', 'bind ssl crt frontend extension:cfg', 'ssl-default-bind-options filename:haproxy.cfg', 'ssl-min-ver filename:haproxy.cfg',
                             'no-tlsv10 bind ssl filename:haproxy.cfg', 'ssl-default-bind-ciphers filename:haproxy.cfg']}[sys.argv[1]]
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../data/%s.json" % (sys.argv[1] if len(sys.argv) > 1 else "repos")); R = {}; totals = {}
for q in Q:
    for pg in range(1, 11):
        for a in range(4):
            r = subprocess.run(["gh", "api", "-X", "GET", "search/code", "-f", "q=" + q, "-f", "per_page=100", "-f", "page=%d" % pg,
                "--jq", "{t:.total_count,i:[.items[]|{r:.repository.full_name,p:.path,f:.repository.fork,v:.repository.private}]}"], capture_output=True, text=True)
            if r.returncode == 0: break
            time.sleep(20)
        else: print("gave up", q, pg, r.stderr[:100], flush=True); break
        d = json.loads(r.stdout); totals[q] = d["t"]
        for i in d["i"]:
            if not i["f"] and not i["v"]: R.setdefault(i["r"], []); i["p"] in R[i["r"]] or R[i["r"]].append(i["p"])
        json.dump({"queries": totals, "repos": R}, open(out, "w"), indent=0)
        print(q, pg, len(d["i"]), len(R), flush=True)
        if len(d["i"]) < 100: break
        time.sleep(6.5)
