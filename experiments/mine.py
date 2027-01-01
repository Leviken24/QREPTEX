"""Extract every TLS-view edit from the history of the sampled repositories (resumable)."""
import collections, hashlib, json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R)
from qryptex import haproxy, view
KIND = sys.argv[1] if len(sys.argv) > 1 else None   # None = nginx group sample, else nginx-general | haproxy-group | haproxy-general
extract = haproxy.extract if (KIND or "").startswith("haproxy") else view.extract
SRC = R + "/data/%s.json" % (KIND or "repos"); OUT = R + "/data/%s.jsonl" % (KIND + "-mined" if KIND else "mined"); MAXF = 15
env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
def git(d, *a, inp=None, t=60):
    return subprocess.run(["git", "-C", d, *a], input=inp, capture_output=True, timeout=t, env=env)
def one(job):
    repo, paths = job; res = {"repo": repo, "files": len(paths), "edits": [], "skip": collections.Counter()}
    d = tempfile.mkdtemp(prefix="mine-", dir="/home/user/src")
    try:
        r = subprocess.run(["git", "clone", "-q", "--bare", "--single-branch", "--filter=blob:none", "https://github.com/" + repo, d + "/r"], capture_output=True, timeout=75, env=env)
        if r.returncode: res["error"] = "clone failed"; return res
        g = d + "/r"
        log = git(g, "log", "--no-merges", "--no-renames", "--raw", "--no-abbrev", "--format=C%x09%H%x09%cI%x09%s", "--", *paths[:MAXF]).stdout.decode("utf8", "replace")
        ch, cur = [], None
        for l in log.splitlines():
            if l.startswith("C\t"): cur = l.split("\t", 3)[1:]
            elif l.startswith(":") and cur:
                m, p = l.split("\t", 1); _, _, o, n, st = m.split()
                if st == "M": ch.append((cur, p, o, n))
                else: res["skip"]["created/deleted"] += 1
        oids = sorted({x for c in ch for x in c[2:]}); V = {}
        if not oids: return res
        for i in range(0, len(oids), 2000):
            git(g, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin", inp="\n".join(oids[i:i + 2000]).encode())
        raw = git(g, "cat-file", "--batch", inp="\n".join(oids).encode()).stdout; i = 0
        while i < len(raw):
            j = raw.index(b"\n", i); h = raw[i:j].split(); 
            if h[1] == b"missing": i = j + 1; continue
            n = int(h[2]); b = raw[j + 1:j + 1 + n]; i = j + 2 + n
            f = d + "/f.conf"; open(f, "wb").write(b)
            try: V[h[0].decode()] = extract(f)
            except view.Unusable as e: V[h[0].decode()] = next((w for w in ("template", "crt-list", "conditional") if w in str(e)), "parse")
            except Exception as e: V[h[0].decode()] = "parse"
        for (sha, date, msg), p, o, n in ch:
            a, b = V.get(o, "missing"), V.get(n, "missing")
            if isinstance(a, str) or isinstance(b, str): res["skip"][a if isinstance(a, str) else b] += 1
            elif not a or not b: res["skip"]["no TLS server on one side"] += 1
            elif view.key(a) == view.key(b): res["skip"]["TLS view unchanged"] += 1
            else: res["edits"].append({"sha": sha, "date": date, "msg": msg[:160], "path": p, "before": a, "after": b})
        return res
    except subprocess.TimeoutExpired: res["error"] = "timeout"; return res
    except Exception as e: res["error"] = repr(e)[:150]; return res
    finally: shutil.rmtree(d, ignore_errors=True)
if __name__ == "__main__":
    done = {json.loads(l)["repo"] for l in open(OUT)} if os.path.exists(OUT) else set()
    jobs = list(json.load(open(SRC))["repos"].items())
    jobs.sort(key=lambda j: hashlib.sha256(j[0].encode()).hexdigest())   # fixed pseudo-random order
    if KIND == "nginx-general": jobs = jobs[:2500]   # PROTOCOL.md
    jobs = [j for j in jobs if j[0] not in done]
    with open(OUT, "a") as f, ThreadPoolExecutor(8) as ex:
        for k, r in enumerate(ex.map(one, jobs)):
            f.write(json.dumps(r) + "\n"); f.flush()
            if k % 25 == 0: print(k, "/", len(jobs), r["repo"], len(r["edits"]), r.get("error", ""), flush=True)
