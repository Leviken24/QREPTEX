"""qryptex: block configuration changes that silently cost clients post-quantum TLS.

  python -m qryptex files OLD.conf NEW.conf         compare two nginx or HAProxy configurations
  python -m qryptex git BASE [HEAD] --path nginx.conf   compare a file, with its includes, between two commits
  python -m qryptex snapshot HOST:PORT [--sni N] -o s.json   record a server you operate
  python -m qryptex diff s1.json s2.json             compare two snapshots
  python -m qryptex clients                          show the probe sets

Exit status: 0 no loss, 1 some client lost post-quantum key exchange, 2 could not decide.
"""
import argparse, json, os, shutil, subprocess, sys, tempfile
from . import clients as C, guard, haproxy, static, view


def probe_set(name):
    if name == "default":
        return C.default()
    if name == "all":
        return C.everyone()
    if name == "cloudflare":
        return {**C.default(), **C.documented()}
    return {k: v for k, v in C.everyone().items() if k in C.witness(name)}


def report(res, as_json):
    if as_json:
        print(json.dumps(res, indent=1))
        return 1 if res["lost"] else 0
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    paint = lambda t, c: "\033[%sm%s\033[0m" % (c, t) if color else t
    def rows(rs, tag, c):
        groups = {}
        for r in rs:
            groups.setdefault((r["listener"], r["client"], str(r["before"]), str(r["after"])), []).append(r["sni"] or "no name sent")
        for (l, cl, b, a), names in groups.items():
            more = " +%d" % (len(names) - 3) if len(names) > 3 else ""
            print("  %s port %-5s %-34s %s -> %s  (%s%s)" % (paint("%-10s" % tag, c), l, cl, b, a, ", ".join(names[:3]), more))
    rows(res["lost"], "LOST", "31")
    rows(res["locked_out"], "LOCKED OUT", "33")
    for v in res["vanished"]:
        print("  %s endpoint %s exists only before the change" % (paint("GONE      ", "33"), v))
    lost = sorted({r["client"] for r in res["lost"]})
    if lost:
        print(paint("BLOCK", "1;31") + "  %d client%s would lose post-quantum key exchange." % (len(lost), "s" * (len(lost) > 1)))
    else:
        print(paint("PASS", "1;32") + "  No client loses post-quantum key exchange." + (" %d gain it." % len({r["client"] for r in res["gained"]}) if res["gained"] else ""))
    if res["locked_out"]:
        print("Warning: clients marked LOCKED OUT could connect before the change and cannot after it.")
    return 1 if lost else 0


def checkout(ref, d):
    os.makedirs(d)
    a = subprocess.run(["git", "archive", ref], capture_output=True)
    if a.returncode:
        raise view.Unusable(a.stderr.decode().strip())
    subprocess.run(["tar", "-x", "-C", d], input=a.stdout, check=True)


def read_pair(old, new):
    kinds = {haproxy.looks_like(p) for p in (old, new)}
    if len(kinds) > 1:
        raise view.Unusable("one file is HAProxy and the other is not")
    hap = kinds.pop()
    return hap, [haproxy.extract(p) if hap else view.extract(p, True) for p in (old, new)]


def main(argv=None):
    p = argparse.ArgumentParser(prog="qryptex", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    def common(x):
        x.add_argument("--clients", default="default", help="default | witness | witness-all | all | cloudflare")
        x.add_argument("--static", action="store_true", help="predict with the OpenSSL model instead of running nginx")
        x.add_argument("--json", action="store_true"); x.add_argument("--nginx", help="nginx binary to replay on"); x.add_argument("--haproxy", help="haproxy binary to replay on")
        return x
    f = common(s.add_parser("files")); f.add_argument("old"); f.add_argument("new")
    g = common(s.add_parser("git")); g.add_argument("base"); g.add_argument("head", nargs="?", default="HEAD"); g.add_argument("--path", required=True)
    n = common(s.add_parser("snapshot")); n.add_argument("target"); n.add_argument("--sni", action="append"); n.add_argument("-o", required=True)
    d = s.add_parser("diff"); d.add_argument("old"); d.add_argument("new"); d.add_argument("--json", action="store_true")
    s.add_parser("clients")
    a = p.parse_args(argv)
    try:
        if a.cmd == "clients":
            for k, v in C.everyone().items():
                print("%-38s shares=%s groups=%s" % (k, ",".join(v["shares"]), ",".join(v["groups"])))
            return 0
        if a.cmd == "diff":
            load = lambda f: {((r["listener"], r["sni"]), r["client"]): r["result"] for r in json.load(open(f))}
            return report(guard.compare(load(a.old), load(a.new)), a.json)
        cl = probe_set(a.clients)
        if a.cmd == "snapshot":
            h, _, pt = a.target.rpartition(":")
            m = guard.measure({(pt, x): (h, int(pt)) for x in (a.sni or [None])}, cl)
            json.dump([{"listener": k[0][0], "sni": k[0][1], "client": k[1], "result": v} for k, v in m.items()], open(a.o, "w"), indent=1)
            if all(v["outcome"] == "fail" for v in m.values()):
                print("no probe succeeded", file=sys.stderr)
                return 2
            return 0
        tmp = None
        if a.cmd == "git":
            tmp = tempfile.mkdtemp(prefix="qryptex-git-")
            try:
                checkout(a.base, tmp + "/a"); checkout(a.head, tmp + "/b")
                hap, vs = read_pair(*(os.path.join(tmp, x, a.path) for x in "ab"))
            finally:
                shutil.rmtree(tmp)
        else:
            hap, vs = read_pair(a.old, a.new)
        if not all(vs):
            raise view.Unusable("no TLS server found in the %s configuration" % ("old" if not vs[0] else "new"))
        if a.static:
            m = [{k: {"outcome": o, "group": o} for k, o in (haproxy if hap else static).predict(v, cl).items()} for v in vs]
        elif hap:
            m = [haproxy.measure_view(v, cl, a.haproxy) for v in vs]
        else:
            m = [guard.measure_view(v, cl, a.nginx) for v in vs]
        return report(guard.compare(*m), a.json)
    except (view.Unusable, ValueError, OSError) as ex:
        print("qryptex: cannot decide: %s" % ex, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
