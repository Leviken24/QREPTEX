import itertools, os, random, socket, subprocess, threading
import pytest
from qryptex import clients, guard, model, view, wire
from qryptex.__main__ import main
from qryptex.nginx import NGINX
from qryptex.witness import is_monotone_closure, losses, minimum_hitting_sets, sound

live = pytest.mark.skipif(not os.path.exists(NGINX), reason="needs nginx on OpenSSL >= 3.5")
HEAD = "http { %s server { listen 443 ssl default_server; server_name a.test; %s } }"


def conf(tmp_path, name, http="", server=""):
    p = tmp_path / name; p.write_text(HEAD % (http, server)); return str(p)


def test_hello_roundtrip():
    for c in clients.everyone().values():
        rec = wire.client_hello(c["shares"], c["groups"], "x.test", c["tls13"], c["tls12"])
        assert wire.parse_client_hello(rec[9:]) == c


def test_parse_groups():
    assert model.parse_groups("?*X25519MLKEM768/prime256v1:?nope") == (("X25519MLKEM768",), ("P-256",))
    with pytest.raises(ValueError): model.parse_groups("nope")


def test_exact_solver_against_brute_force():
    rnd = random.Random(1)
    for _ in range(300):
        n = rnd.randint(2, 5); V = {rnd.randrange(1 << n) for _ in range(rnd.randint(2, 6))} | {0}
        P = [(a, b) for a in V for b in V]
        best = min(bin(t).count("1") for t in range(1 << n) if sound(t, P))
        sols = minimum_hitting_sets(losses(P), n)
        assert all(bin(s).count("1") == best for s in sols)
        # the theorem: both characterisations agree on every probe set
        assert all(sound(t, P) == is_monotone_closure(t, V) for t in range(1 << n))


def test_include_and_inheritance(tmp_path):
    (tmp_path / "tls.inc").write_text("ssl_ecdh_curve X25519:P-256;")
    v = view.extract(conf(tmp_path, "n.conf", "include tls.inc;"), True)
    assert v[0]["tls"]["ssl_ecdh_curve"] == ["X25519:P-256"]


def test_template_refused(tmp_path):
    with pytest.raises(view.Unusable): view.extract(conf(tmp_path, "n.conf", server="ssl_ecdh_curve ${CURVES};"))


@live
@pytest.mark.parametrize("old,new,code", [
    ("", "ssl_ecdh_curve secp384r1;", 1),                                       # classic hardening advice
    ("ssl_ecdh_curve X25519MLKEM768:X25519;", "ssl_ecdh_curve X25519:X25519MLKEM768;", 0),
    ("ssl_ecdh_curve X25519:X25519MLKEM768;", "ssl_ecdh_curve X25519:X25519MLKEM768; ssl_prefer_server_ciphers on;", 1),
    ("", "ssl_protocols TLSv1.2;", 1),
    ("ssl_protocols TLSv1.2;", "", 0),
    ("", "ssl_ecdh_curve no_such_group;", 2)])
def test_files(tmp_path, old, new, code):
    assert main(["files", "--static", conf(tmp_path, "a", server=old), conf(tmp_path, "b", server=new)]) == code
    assert main(["files", conf(tmp_path, "a", server=old), conf(tmp_path, "b", server=new)]) == code


@pytest.mark.parametrize("mode", [["--static"], pytest.param([], marks=live)])
def test_hybrid_only_warns_that_older_clients_are_locked_out(tmp_path, capsys, mode):
    assert main(["files", *mode, conf(tmp_path, "a"), conf(tmp_path, "b", server="ssl_ecdh_curve X25519MLKEM768;")]) == 0
    assert "Java 21" in capsys.readouterr().out


@live
def test_pinned_go_client_misses_what_browsers_lose(tmp_path):
    a = view.extract(conf(tmp_path, "a", server="ssl_ecdh_curve X25519:X25519MLKEM768;"))
    b = view.extract(conf(tmp_path, "b", server="ssl_ecdh_curve X25519:X25519MLKEM768; ssl_prefer_server_ciphers on;"))
    lost = {r["client"] for r in guard.compare(guard.measure_view(a, clients.default()), guard.measure_view(b, clients.default()))["lost"]}
    assert "Chromium" in lost and "Go 1.27 crypto/tls" not in lost


@live
def test_default_server_decides_for_other_names(tmp_path):
    t = "http{server{listen 443 ssl default_server;server_name a.test;%s}server{listen 443 ssl;server_name b.test;ssl_ecdh_curve X25519MLKEM768;}}"
    for n, s in (("a", ""), ("b", "ssl_ecdh_curve X25519;")): (tmp_path / n).write_text(t % s)
    r = guard.compare(*(guard.measure_view(view.extract(str(tmp_path / n)), clients.default()) for n in "ab"))
    assert "b.test" in {x["sni"] for x in r["lost"]}


@live
@pytest.mark.parametrize("text", ["server{listen 443 ssl;server_name www.;}server{listen 443 ssl default_server;ssl_protocols TLSv1.2;}",   # never matches
                                  "server{listen 443 ssl;ssl_protocols TLSv1.2 TLSV1.3;}"])                                                 # case is ignored
def test_static_matches_live_on_oddities_from_real_files(tmp_path, text):
    from qryptex import static
    (tmp_path / "a").write_text("http{%s}" % text)
    v = view.extract(str(tmp_path / "a")); c = clients.default()
    assert {k: r["outcome"] for k, r in guard.measure_view(v, c).items()} == static.predict(v, c)


@live
def test_git_mode(tmp_path, monkeypatch):
    g = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True, capture_output=True)
    g("init", "-q"); conf(tmp_path, "nginx.conf", "include tls.inc;"); (tmp_path / "tls.inc").write_text("ssl_ecdh_curve auto;")
    g("add", "."); g("commit", "-qm", "a"); (tmp_path / "tls.inc").write_text("ssl_ecdh_curve X25519;"); g("commit", "-qam", "b")
    monkeypatch.chdir(tmp_path)
    assert main(["git", "HEAD~1", "--path", "nginx.conf"]) == 1


def test_dead_server_is_undecided(tmp_path):
    assert main(["snapshot", "127.0.0.1:1", "-o", str(tmp_path / "s")]) == 2


@live
def test_flat_hybrid_list_is_worse_than_the_default_for_retry_clients(tmp_path):
    """Spelling the hybrid out with ':' drops the retry that OpenSSL's built-in default performs."""
    a, b, c = (conf(tmp_path, n, server=s) for n, s in (("a", ""), ("b", "ssl_ecdh_curve X25519MLKEM768:X25519:P-256;"),
                                                          ("c", "ssl_ecdh_curve X25519MLKEM768/X25519:P-256;")))
    assert main(["files", a, b]) == 0                       # every default client is fine
    assert main(["files", a, b, "--clients", "all"]) == 1   # a client that waits for a retry is not
    assert main(["files", a, c, "--clients", "all"]) == 0   # '/' keeps it


def test_site_behind_cloudflare_loses_what_browsers_keep(tmp_path):
    a, b = conf(tmp_path, "a"), conf(tmp_path, "b", server="ssl_ecdh_curve X25519MLKEM768:X25519:P-256;")
    assert main(["files", "--static", a, b]) == 0
    assert main(["files", "--static", a, b, "--clients", "cloudflare"]) == 1


HAP = os.environ.get("QRYPTEX_HAPROXY", "/home/user/src/haproxy/haproxy")
needs_haproxy = pytest.mark.skipif(not os.path.exists(HAP), reason="needs haproxy on OpenSSL >= 3.5")


def hconf(tmp_path, name, bind="", glob=""):
    p = tmp_path / name
    p.write_text("# edge\nglobal\n  maxconn 10\n  %s\nfrontend f\n  bind :443 ssl crt /x.pem %s\n" % (glob, bind)); return str(p)


@pytest.mark.parametrize("mode", ["--static", pytest.param("--haproxy=" + HAP, marks=needs_haproxy)])
@pytest.mark.parametrize("old,new,code", [
    (("", ""), ("curves X25519:P-256", ""), 1),
    (("", ""), ("", "ssl-default-bind-curves X25519:P-256"), 1),
    (("", "ssl-default-bind-curves X25519"), ("curves X25519MLKEM768", "ssl-default-bind-curves X25519"), 0),   # bind line wins
    (("", ""), ("", "ssl-default-bind-options ssl-max-ver TLSv1.2"), 1),
    (("", ""), ("force-tlsv12", ""), 1),
    (("", ""), ("force-tlsv12 ssl-max-ver TLSv1.3", ""), 0),                         # the later option wins
    (("", ""), ("no-tlsv13 ssl-min-ver TLSv1.2", ""), 0),                            # no-* is ignored beside a range
    (("curves X25519:X25519MLKEM768 prefer-client-ciphers", ""), ("curves X25519:X25519MLKEM768", ""), 1)])     # server order is the default
def test_haproxy(tmp_path, mode, old, new, code):
    assert main(["files", mode, hconf(tmp_path, "a", *old), hconf(tmp_path, "b", *new)]) == code


@pytest.mark.parametrize("bind,glob", [("crt-list /l", ""), ("", ".if defined(X)"), ("curves ${C}", "")])
def test_haproxy_undecided(tmp_path, bind, glob):
    assert main(["files", "--static", hconf(tmp_path, "a"), hconf(tmp_path, "b", bind, glob)]) == 2


def test_same_list_differs_between_nginx_and_haproxy():
    from qryptex import haproxy, static
    c = clients.default(); g = "X25519:X25519MLKEM768"
    n = static.predict([{"listen": [("443", True)], "names": [], "tls": {"ssl_ecdh_curve": [g]}}], c)
    h = haproxy.predict([{"port": "443", "opts": {"curves": g}}], c)
    assert n[(("443", None), "Chromium")] == "pq" and h[(("443", None), "Chromium")] == "classical"


def test_mixed_formats_are_undecided(tmp_path):
    assert main(["files", "--static", hconf(tmp_path, "a"), conf(tmp_path, "b")]) == 2
