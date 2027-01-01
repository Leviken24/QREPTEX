"""qryptex: block configuration changes that silently cost clients post-quantum TLS.

  qryptex scan [PATH]                 check every web server settings file in a folder
  qryptex fix [PATH] [--write]        show, or make, the repairs
  qryptex report [PATH] -o FILE       write a web page to share with others
  qryptex files OLD NEW               compare two configurations
  qryptex git BASE [HEAD]             compare every changed configuration between two commits
  qryptex snapshot HOST:PORT -o FILE  record a server you operate
  qryptex diff FILE FILE              compare two snapshots
  qryptex clients                     show the recorded clients

Exit status: 0 no loss, 1 some client lost post-quantum key exchange, 2 could not decide.
"""
import argparse, difflib, json, os, shutil, subprocess, sys, tempfile
from . import clients as C, formats, guard, lint, report as out_report, view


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


def paint(t, c):
    return "\033[%sm%s\033[0m" % (c, t) if sys.stdout.isatty() and "NO_COLOR" not in os.environ else t


def annotate(level, path, line, text):
    """A note on the line, shown by GitHub in the pull request."""
    esc = lambda x, more="": "".join("%%%02X" % ord(ch) if ch in "%\r\n" + more else ch for ch in str(x))
    print("::%s file=%s,line=%d,title=Qryptex::%s" % (level, esc(path, ":,"), line, esc(text)))


def summary(text):
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text + "\n")


def cell(x):
    return str(x).replace("|", "\\|").replace("<", "&lt;").replace("\n", " ")


def do_scan(a):
    if not os.path.exists(a.path):
        raise view.Unusable("no such file or folder: " + a.path)
    n, found, skipped = lint.scan(a.path)
    if a.sarif:
        with open(a.sarif, "w") as f: json.dump(out_report.sarif(found, a.path), f, indent=1)
    if a.json:
        print(json.dumps({"files": n, "findings": found, "undecided": skipped}, indent=1))
    else:
        for r in found:
            print("%s  %s:%d" % (paint("%-7s" % r["level"].upper(), "31" if r["level"] == "error" else "33"), r["file"], r["line"]))
            print("         " + r["problem"])
            if r["fixed"]: print("         " + paint("fix: " + r["fixed"].strip(), "32"))
            if a.github: annotate(r["level"], r["file"], r["line"], r["problem"])
        for r in skipped:
            print("%s  %s: %s" % (paint("PARTLY ", "33"), r["file"], r["reason"]))
        e = sum(r["level"] == "error" for r in found)
        print("%s  %d file%s read, %d error%s, %d warning%s" % (paint("RISK", "1;31") if e else paint("OK", "1;32"), n, "s" * (n != 1), e, "s" * (e != 1), len(found) - e, "s" * (len(found) - e != 1)))
        if any(r["fixed"] for r in found): print("Run `qryptex fix %s` to see the repairs. They need a recent server: OpenSSL 3.5, Caddy 2.10 or Traefik 3.5, or later." % a.path)
        summary("### Qryptex scan\n%d files read.\n" % n + ("\n| | File | Problem |\n|---|---|---|\n" + "\n".join("| %s | `%s:%d` | %s |" % (r["level"], cell(r["file"]), r["line"], cell(r["problem"])) for r in found) if found else "\nNothing risky found."))
    return 1 if any(r["level"] == "error" for r in found) else 0 if n else 2


def do_report(a):
    if not os.path.exists(a.path):
        raise view.Unusable("no such file or folder: " + a.path)
    text, bad, n = out_report.page(a.path)
    with open(a.out, "w", encoding="utf-8") as f: f.write(text)
    print("Wrote %s: %d file%s, %d problem%s." % (a.out, n, "s" * (n != 1), bad, "s" * (bad != 1)))
    return 0


def do_fix(a):
    if not os.path.exists(a.path):
        raise view.Unusable("no such file or folder: " + a.path)
    n = 0
    for p in lint.candidates(a.path):
        with open(p, newline="") as f: old = f.read()
        new = lint.fixed_text(old, formats.kind(p))
        if new == old: continue
        n += 1
        for l in difflib.unified_diff(old.split("\n"), new.split("\n"), p, p + " (fixed)", lineterm="", n=1):
            print(paint(l.rstrip("\r"), {"+": "32", "-": "31"}.get(l[0], "0")))
        if a.write:
            with open(p, "w", newline="") as f: f.write(new)
    print("%d file%s %s." % (n, "s" * (n != 1), "changed" if a.write else "would change. Add --write to change them") if n else "Nothing to fix.")
    if n: print("The server must be recent (OpenSSL 3.5, Caddy 2.10 or Traefik 3.5, or later): older versions refuse these lists. Check the file with your server first, for example `nginx -t`.")
    return 0


def changed(base, head):
    r = subprocess.run(["git", "diff", "--name-only", "--diff-filter=M", "-z", base, head, "--"], capture_output=True, text=True)
    if r.returncode:
        raise view.Unusable(r.stderr.strip())
    return [p for p in r.stdout.split("\0") if p and lint.NAME.search(p)]


def compare_files(old, new, a, cl, includes=True):
    ks = [formats.kind(p) for p in (old, new)]
    if ks[0] != ks[1]:
        raise view.Unusable("one file is %s and the other %s" % tuple(ks))
    k = ks[0]; vs = [formats.extract(k, p, includes) for p in (old, new)]
    if not all(vs):
        raise view.Unusable("no TLS server found in the %s configuration" % ("old" if not vs[0] else "new"))
    if a.static:
        m = [{t: {"outcome": o, "group": {"pq": "quantum-safe", "classical": "older", "fail": "no connection"}[o]} for t, o in formats.predict(k, v, cl).items()} for v in vs]
    else:
        m = [formats.measure(k, v, cl, {formats.NGINX: a.nginx, formats.HAPROXY: a.haproxy, formats.APACHE: a.httpd, formats.CADDY: a.caddy, formats.TRAEFIK: a.traefik}[k]) for v in vs]
    return guard.compare(*m)


def do_git(a, cl):
    base = a.base
    if not a.path:             # like a pull request: compare with the point where the branches split
        r = subprocess.run(["git", "merge-base", a.base, a.head], capture_output=True, text=True)
        base = r.stdout.strip() or a.base
    paths = [a.path] if a.path else changed(base, a.head)
    tmp = tempfile.mkdtemp(prefix="qryptex-git-"); codes = []; every = {}; rows = []
    try:
        checkout(base, tmp + "/a"); checkout(a.head, tmp + "/b")
        for p in paths:
            o, n = (os.path.join(tmp, x, p) for x in "ab")
            if not a.path and not (lint.is_config(o) or lint.is_config(n)): continue
            try: res = compare_files(o, n, a, cl)
            except (view.Unusable, ValueError) as ex:
                if a.path: raise
                print("%s  %s: %s" % (paint("SKIPPED", "33"), p, str(ex).replace(tmp + "/a/", "").replace(tmp + "/b/", ""))); codes.append(0 if a.allow_undecided else 2); rows.append("| %s | could not decide |" % cell("`%s`" % p)); continue
            every[p] = res
            if not a.json:
                if not a.path: print(paint(p, "1"))
                report(res, False)
            lost = sorted({r["client"] for r in res["lost"]}); codes.append(1 if lost else 0)
            rows.append("| `%s` | %s |" % (cell(p), "**%d clients lose it:** %s" % (len(lost), cell(", ".join(lost))) if lost else "nobody loses it"))
            if lost and a.github:
                with open(n, newline="") as f: notes = lint.check_text(f.read(), formats.kind(n))
                for r in notes or [{"line": 1, "problem": "this change costs %d clients quantum-safe encryption" % len(lost)}]:
                    annotate("error", p, r["line"], r["problem"])
    finally:
        shutil.rmtree(tmp)
    if a.json: print(json.dumps(every[a.path] if a.path else every, indent=1))
    elif not codes: print("No changed web server settings.")
    summary("### Qryptex: does this change cost anyone quantum-safe encryption?\n" + ("| File | Result |\n|---|---|\n" + "\n".join(rows) if rows else "No changed server settings."))
    return 1 if 1 in codes else 2 if 2 in codes else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="qryptex", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    def common(x):
        x.add_argument("--clients", default="default", help="default | witness | witness-all | all | cloudflare")
        x.add_argument("--static", action="store_true", help="predict with the OpenSSL model instead of running the server")
        x.add_argument("--json", action="store_true"); x.add_argument("--nginx", help="nginx binary to replay on"); x.add_argument("--haproxy", help="haproxy binary to replay on"); x.add_argument("--httpd", help="Apache binary to replay on"); x.add_argument("--caddy", help="Caddy binary to replay on"); x.add_argument("--traefik", help="Traefik binary to replay on")
        return x
    f = common(s.add_parser("files")); f.add_argument("old"); f.add_argument("new")
    g = common(s.add_parser("git")); g.add_argument("base"); g.add_argument("head", nargs="?", default="HEAD"); g.add_argument("--path", help="one file, with the files it includes; default: every changed configuration"); g.add_argument("--allow-undecided", action="store_true", help="do not fail for a file that cannot be decided"); g.add_argument("--github", action="store_true", help="mark the lines in the pull request")
    n = common(s.add_parser("snapshot")); n.add_argument("target"); n.add_argument("--sni", action="append"); n.add_argument("-o", required=True)
    d = s.add_parser("diff"); d.add_argument("old"); d.add_argument("new"); d.add_argument("--json", action="store_true")
    s.add_parser("clients")
    sc = s.add_parser("scan"); sc.add_argument("path", nargs="?", default="."); sc.add_argument("--json", action="store_true"); sc.add_argument("--github", action="store_true", help="mark the lines in the pull request")
    sc.add_argument("--sarif", metavar="FILE", help="also write the results for GitHub's Security tab")
    rp = s.add_parser("report"); rp.add_argument("path", nargs="?", default="."); rp.add_argument("-o", "--out", default="qryptex-report.html")
    fx = s.add_parser("fix"); fx.add_argument("path", nargs="?", default="."); fx.add_argument("--write", action="store_true", help="change the files")
    a = p.parse_args(argv)
    try:
        if a.cmd == "clients":
            for k, v in C.everyone().items():
                print("%-38s shares=%s groups=%s" % (k, ",".join(v["shares"]), ",".join(v["groups"])))
            return 0
        if a.cmd == "scan":
            return do_scan(a)
        if a.cmd == "report":
            return do_report(a)
        if a.cmd == "fix":
            return do_fix(a)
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
        if a.cmd == "git":
            return do_git(a, cl)
        return report(compare_files(a.old, a.new, a, cl), a.json)
    except (view.Unusable, ValueError, OSError) as ex:
        print("qryptex: cannot decide: %s" % ex, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
