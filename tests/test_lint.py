"""scan, fix, git on a whole repository, and Apache."""
import os, random, subprocess
import pytest
from qryptex import apache, clients, formats, lint, model, view
from qryptex.__main__ import main

HTTPD = os.environ.get("QRYPTEX_HTTPD", "/opt/httpd/bin/httpd")
needs_apache = pytest.mark.skipif(not os.path.exists(HTTPD), reason="needs Apache on OpenSSL >= 3.5")
N = "server {\n    listen 443 ssl;\n    %s\n}\n"
H = "global\n    %s\nfrontend f\n    bind :443 ssl crt /x.pem %s\n"
A = "<VirtualHost *:443>\n    ServerName a.test\n    SSLEngine on\n    %s\n</VirtualHost>\n"
Y = "tls:\n  options:\n    default:\n      %s\n"
D = "a.test {\n\ttls internal {\n\t\t%s\n\t}\n}\n"
CAPABLE = {n: c for n, c in clients.default().items() if set(c["groups"]) & lint.PQ}


@pytest.mark.parametrize("text,line,level", [
    (N % "ssl_ecdh_curve secp384r1; # old", 3, "error"), (N % "# ssl_ecdh_curve secp384r1;", 0, ""), (N % "ssl_ecdh_curve auto;", 0, ""),
    (N % "ssl_ecdh_curve 'X25519MLKEM768:X25519';", 3, "warning"), (N % "ssl_protocols TLSv1.2;", 3, "error"), (N % "ssl_ecdh_curve X25519MLKEM768;", 3, "warning"),
    (N % "ssl_prefer_server_ciphers on; ssl_ecdh_curve X25519:X25519MLKEM768;", 3, "error"), (N % "ssl_conf_command Groups X25519;", 3, "error"),
    (H % ("ssl-default-bind-curves X25519:P-256", ""), 2, "error"), (H % ("maxconn 9", "no-tlsv13"), 4, "error"), (H % ("maxconn 9", "force-tlsv12 ssl-max-ver TLSv1.3"), 0, ""),
    (A % "SSLOpenSSLConfCmd Curves secp384r1", 4, "error"), (A % "SSLProtocol all -TLSv1.3", 4, "error"), (A % "SSLProtocol -all +TLSv1.2 +TLSv1.3", 0, ""),
    (D % "curves x25519 secp256r1", 3, "error"), (D % "curves x25519 x25519mlkem768", 0, ""), (D % "protocols tls1.2 tls1.2", 3, "error"), (D % "protocols tls1.2", 0, ""),
    (Y % "curvePreferences: [CurveP256, X25519]", 4, "error"), (Y % 'curvePreferences:\n        - "X25519"\n        - CurveP384', 4, "error"), (Y % "maxVersion: VersionTLS12", 4, "error"), (Y % "curvePreferences: [X25519, X25519MLKEM768]", 0, "")])
def test_scan_finds_the_line_and_fix_repairs_it(tmp_path, text, line, level):
    p = tmp_path / "site.conf"; p.write_text(text); k = formats.kind(str(p))
    r = lint.check_text(text, k)
    assert (r[0]["line"], r[0]["level"]) == (line, level) if line else r == []
    assert main(["scan", str(tmp_path)]) == (level == "error")
    main(["fix", str(tmp_path)]); assert p.read_text() == text                 # a preview changes nothing
    main(["fix", str(tmp_path), "--write"])
    assert lint.check_text(p.read_text(), k) == [] and (line or p.read_text() == text)
    out = formats.predict(k, formats.extract(k, str(p)), {**CAPABLE, **clients.documented()})
    assert set(out.values()) == {"pq"} and len(p.read_text().split("\n")) - len(text.split("\n")) in (0, "curvePreferences:\n" in text and bool(line))


def test_fix_keeps_what_the_operator_chose():
    assert lint.safe_list("secp384r1") == "X25519MLKEM768/secp384r1"
    assert lint.safe_list("X25519:SecP256r1MLKEM768:X25519MLKEM768") == "X25519MLKEM768/SecP256r1MLKEM768/X25519"


def test_fix_never_takes_protection_or_access_away():
    rnd = random.Random(5); G = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P-256", "P-384", "P-521"]; C = clients.everyone(); bad = []
    for _ in range(1500):
        g = rnd.sample(G, rnd.randint(1, 6)); old = "".join(x + rnd.choice(":/") for x in g)[:-1]; pref = rnd.random() < .5
        for n, c in C.items():
            a, b = (model.outcome((model.parse_groups(x), pref, True), c) for x in (old, lint.safe_list(old)))
            if {"fail": 0, "classical": 1, "pq": 2}[b] < {"fail": 0, "classical": 1, "pq": 2}[a]: bad.append((old, n, a, b))
    assert not bad, (len(bad), bad[:3])


def git(d, *a):
    subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True, capture_output=True)


def test_git_checks_every_changed_file_and_marks_the_line(tmp_path, monkeypatch, capsys):
    r = tmp_path / "r"; (r / "web").mkdir(parents=True); git(r, "init", "-q")
    for f in ("web/a.conf", "web/b.conf", "web/c.conf"): (r / f).write_text(N % "")
    (r / "notes.txt").write_text("x"); git(r, "add", "."); git(r, "commit", "-qm", "a")
    (r / "web/a.conf").write_text(N % "ssl_ecdh_curve secp384r1;"); (r / "web/b.conf").write_text(N % "ssl_protocols TLSv1.2 TLSv1.3;"); (r / "notes.txt").write_text("ssl_ecdh_curve x"); git(r, "commit", "-qam", "b")
    monkeypatch.chdir(r); monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "s.md"))
    assert main(["git", "HEAD~1", "--static", "--github"]) == 1
    out = capsys.readouterr().out
    assert "::error file=web/a.conf,line=3," in out and "web/c.conf" not in out and "nobody loses it" in (tmp_path / "s.md").read_text()
    assert main(["git", "HEAD", "--static"]) == 0


@pytest.mark.parametrize("text", [A % "SSLProtocol ${P}", "<IfDefine X>\n" + A % "SSLProtocol all" + "</IfDefine>", "<VirtualHost *:443>\nSSLEngine on\n", A % "SSLOpenSSLConfCmd MaxProtocol TLSv1.2"])
def test_apache_undecided(text):
    with pytest.raises(view.Unusable): apache.parse(text)


@pytest.mark.parametrize("mode", [["--static"], pytest.param(["--httpd", HTTPD], marks=needs_apache)])
def test_apache_first_site_decides_the_groups(tmp_path, mode):
    two = lambda x: A % x + (A % "SSLOpenSSLConfCmd Groups X25519MLKEM768").replace("a.test", "b.test")
    for n, x in (("a", ""), ("b", "SSLOpenSSLConfCmd Groups X25519:P-256")): (tmp_path / n).write_text(two(x))
    assert main(["files", *mode, str(tmp_path / "a"), str(tmp_path / "b")]) == 1
    assert main(["files", *mode, str(tmp_path / "b"), str(tmp_path / "a")]) == 0
    assert apache.predict(apache.parse(two("SSLOpenSSLConfCmd Groups X25519:P-256")), {"c": clients.default()["Chromium"]})[(("443", "b.test"), "c")] == "classical"


@pytest.mark.parametrize("kind,env,old,new", [(formats.CADDY, "QRYPTEX_CADDY", D % "protocols tls1.2", D % "curves x25519"), (formats.TRAEFIK, "QRYPTEX_TRAEFIK", Y % "minVersion: VersionTLS12", Y % "maxVersion: VersionTLS12")])
def test_go_servers_live_and_predicted(tmp_path, kind, env, old, new):
    (tmp_path / "a").write_text(old); (tmp_path / "b").write_text(new); binary = os.environ.get(env, "")
    assert formats.kind(str(tmp_path / "a")) == kind
    for mode in [["--static"]] + ([["--" + kind.lower(), binary]] if os.path.exists(binary) else []):
        assert main(["files", *mode, str(tmp_path / "a"), str(tmp_path / "b")]) == 1
        assert main(["files", *mode, str(tmp_path / "b"), str(tmp_path / "a")]) == 0


def test_order_matters_to_nginx_but_not_to_caddy():
    c = clients.default()["Chromium"]; g = ("X25519", "X25519MLKEM768")
    assert model.outcome(((g,), True, True), c) == "classical" and model.outcome((frozenset(g), "go", True), c) == "pq"


def test_report_and_sarif(tmp_path, monkeypatch):
    import json
    monkeypatch.chdir(tmp_path); (tmp_path / "a.conf").write_text(N % "ssl_ecdh_curve secp384r1; # <script>"); (tmp_path / "Caddyfile").write_text(D % "curves x25519mlkem768 x25519")
    assert main(["scan", ".", "--sarif", "s.json"]) == 1 and main(["report", ".", "-o", "r.html"]) == 0
    r = json.loads((tmp_path / "s.json").read_text())["runs"][0]["results"]; page = (tmp_path / "r.html").read_text()
    assert [(x["level"], x["locations"][0]["physicalLocation"]) for x in r] == [("error", {"artifactLocation": {"uri": "a.conf"}, "region": {"startLine": 3}})]
    assert "<script>" not in page and "1 setting weakens encryption" in page and "Chromium: new" in page and "Chromium: older" in page


def test_editor_addon_and_website_share_one_checker():
    import json
    root = os.path.join(os.path.dirname(__file__), "..")
    assert json.load(open(root + "/editor/vscode/package.json"))["version"] in open(root + "/pyproject.toml").read()
