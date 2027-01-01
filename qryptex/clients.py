import json, os
D = os.path.join(os.path.dirname(__file__), "..", "data")
def load(name):
    return {k: v for k, v in json.load(open(os.path.join(D, name + "_clients.json"))).items() if "error" not in v}
def default(): return load("captured")
def everyone(): return {**load("captured"), **load("configured")}
def documented():
    """Cloudflare's connection to an origin, built from its documentation by experiments/cloudflare.py, not recorded."""
    return load("documented")
def witness(name="witness"):
    """Offline minimum sets from experiments/witness_study.py (three-hybrid universe, any edit)."""
    want = {"witness": "default clients", "witness-all": "default + configured"}[name]
    return next(r["example"] for r in json.load(open(os.path.join(D, "witness_study.json")))
                if r["population"] == want and r["universe"] == "three hybrids" and r["edits"] == "any edit")
