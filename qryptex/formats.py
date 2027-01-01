"""One interface over the five supported servers."""
import os, re
from . import apache, goservers, guard, haproxy, static, view

NGINX, HAPROXY, APACHE, CADDY, TRAEFIK = "nginx", "HAProxy", "Apache", "Caddy", "Traefik"


def kind(path):
    try:
        with open(path, errors="replace") as f:
            text = f.read()
    except OSError as ex:
        raise view.Unusable(str(ex))
    name = os.path.basename(path).lower()
    return (HAPROXY if haproxy.looks_like(path) else CADDY if "caddyfile" in name else APACHE if apache.looks_like(text) else
            TRAEFIK if goservers.looks_like_traefik(text) or re.search(r"\.(ya?ml|toml)$", name) else CADDY if goservers.looks_like_caddy(text) else NGINX)


def read(path):
    with open(path, errors="replace") as f:
        return f.read()


def extract(k, path, includes=True):
    return {NGINX: lambda: view.extract(path, includes), HAPROXY: lambda: haproxy.extract(path), APACHE: lambda: apache.extract(path),
            CADDY: lambda: goservers.parse_caddy(read(path)), TRAEFIK: lambda: goservers.parse_traefik(read(path))}[k]()


def predict(k, v, clients):
    return {NGINX: static.predict, HAPROXY: haproxy.predict, APACHE: apache.predict, CADDY: goservers.predict_caddy, TRAEFIK: goservers.predict_traefik}[k](v, clients)


def measure(k, v, clients, binary=None):
    return {NGINX: guard.measure_view, HAPROXY: haproxy.measure_view, APACHE: apache.measure_view, CADDY: goservers.measure_caddy, TRAEFIK: goservers.measure_traefik}[k](v, clients, binary)
