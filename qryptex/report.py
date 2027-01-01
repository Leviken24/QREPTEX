"""Results to hand to other people: a single web page, and SARIF for GitHub's Security tab."""
import html, json, os
from . import clients as C, formats, lint, view

RULES = {"error": ("quantum-safe-lost", "A setting takes quantum-safe encryption away from some client"), "warning": ("quantum-safe-risk", "A setting leaves some client behind")}


def sarif(found, root):
    """SARIF 2.1.0. File names are relative to the folder that the command runs in."""
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Qryptex", "informationUri": "https://github.com/Leviken24/QREPTEX", "rules": [{"id": i, "shortDescription": {"text": t}, "defaultConfiguration": {"level": l}} for l, (i, t) in RULES.items()]}},
        "results": [{"ruleId": RULES[r["level"]][0], "level": r["level"], "message": {"text": r["problem"] + ("\n\nSuggested line: " + r["fixed"].strip() if r["fixed"] else "")},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": os.path.relpath(r["file"]).replace(os.sep, "/")}, "region": {"startLine": r["line"]}}}]} for r in found]}]}


def status(path):
    """{client: worst outcome over every address in the file}, or a reason why it is unknown."""
    try:
        k = formats.kind(path); v = formats.extract(k, path)
        if not v: return "no HTTPS server found in this file"
        out = {}
        for (_, c), o in formats.predict(k, v, C.default()).items(): out[c] = min(out.get(c, "pq"), o, key=["fail", "classical", "pq"].index)
        return out
    except (view.Unusable, ValueError) as ex: return str(ex)


CSS = """:root{color-scheme:light dark;--bg:light-dark(#fff,#04140d);--ink:light-dark(#0b0f0d,#eef7f2);--line:light-dark(#0b0f0d,#5d7469);--code:light-dark(#f5f7f6,#0a2017)}*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.55 "Schibsted Grotesk",system-ui,sans-serif}header,main{padding:32px max(5vw,16px)}header{background:#00a86b;color:#04140d}header.bad{background:#ffd6e0;color:#4a0418}h1{font-size:clamp(30px,5vw,48px);line-height:1.08;margin:0 0 10px}h2{font:700 21px/1.3 ui-monospace,monospace;margin:36px 0 10px;overflow-wrap:anywhere}p{margin:0 0 10px;max-width:70ch}
.f{border:2px solid var(--line);border-radius:6px;padding:14px 16px;margin:0 0 12px}.f b{color:light-dark(#a3143c,#ffb3c6)}.f.warning b{color:light-dark(#7a5200,#ffd479)}pre{background:var(--code);padding:10px 12px;margin:8px 0 0;overflow-x:auto;font:15px/1.5 ui-monospace,monospace}ul{display:flex;flex-wrap:wrap;gap:8px;list-style:none;padding:0;margin:12px 0}li{border:2px solid var(--line);border-radius:5px;padding:4px 10px;font-size:15px}li.pq{background:#00a86b;color:#04140d}li.classical{background:#ffd6e0;color:#4a0418}li.fail{border-style:dashed}small{font-size:14px}"""


def page(root):
    e = html.escape; n, found, skipped = lint.scan(root); files = {}
    for p in lint.candidates(root): files[p] = [r for r in found if r["file"] == p]
    bad = sum(r["level"] == "error" for r in found); word = {"pq": "new", "classical": "older", "fail": "cannot connect"}; body = ""
    for p, rs in files.items():
        st = status(p); body += "<section><h2>%s</h2>" % e(os.path.relpath(p, root) if os.path.isdir(root) else os.path.basename(p))
        body += "".join('<div class="f %s"><b>%s, line %d</b><br>%s%s</div>' % (r["level"], "Problem" if r["level"] == "error" else "Warning", r["line"], e(r["problem"]), "<br>Suggested line:<pre>%s</pre>" % e(r["fixed"].strip()) if r["fixed"] else "") for r in rs) or "<p>No risky line found.</p>"
        body += "<ul>" + "".join('<li class="%s">%s: %s</li>' % (o, e(c), word[o]) for c, o in st.items()) + "</ul>" if isinstance(st, dict) else "<p><small>Who gets what could not be worked out: %s</small></p>" % e(st)
        body += "</section>"
    head = "%d setting%s weaken%s encryption" % (bad, "s" * (bad != 1), "s" * (bad == 1)) if bad else "No risky settings found" if n else "No server settings found"
    return """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Qryptex report</title><style>%s</style></head><body><header class="%s"><h1>%s</h1><p>%d server settings file%s checked. Each label below is a visitor: <b>new</b> means the lock that future quantum computers should not be able to open, <b>older</b> means the previous kind.</p></header><main>%s<p style="margin-top:40px"><small>Predicted by <a href="https://github.com/Leviken24/QREPTEX" style="color:inherit">Qryptex</a> for recent servers (OpenSSL 3.5, Caddy 2.10, Traefik 3.5, or later). If a file holds several sites, a visitor shows its worst result.</small></p></main></body></html>""" % (CSS, "bad" if bad else "", head, n, "s" * (n != 1), body), bad, n
