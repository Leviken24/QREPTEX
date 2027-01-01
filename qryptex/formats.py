"""One interface over the three supported servers."""
import os
from . import apache, guard, haproxy, static, view

NGINX, HAPROXY, APACHE = "nginx", "HAProxy", "Apache"


def kind(path):
    try:
        with open(path, errors="replace") as f:
            text = f.read()
    except OSError as ex:
        raise view.Unusable(str(ex))
    return HAPROXY if haproxy.looks_like(path) else APACHE if apache.looks_like(text) else NGINX


def extract(k, path, includes=True):
    return view.extract(path, includes) if k == NGINX else haproxy.extract(path) if k == HAPROXY else apache.extract(path)


def predict(k, v, clients):
    return {NGINX: static, HAPROXY: haproxy, APACHE: apache}[k].predict(v, clients)


def measure(k, v, clients, binary=None):
    return {NGINX: guard, HAPROXY: haproxy, APACHE: apache}[k].measure_view(v, clients, binary)
