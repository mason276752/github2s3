"""A small client of the admin API (/__admin/*), shared by configure.py and test_admin.py."""
import json, os, urllib.error, urllib.request

EP = os.environ.get("ENDPOINT", "http://127.0.0.1:8787")
SETUP_TOKEN = "e2e-setup"
USER, PASSWORD = "admin", "password1"


def call(method, route, token=None, body=None, headers=None):
    """(status, JSON body or raw bytes, headers) of an admin API request."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"{EP}/__admin/{route}", data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if token:
        req.add_header("authorization", f"Bearer {token}")
    if body is not None:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw), e.headers
        except ValueError:
            return e.code, raw, e.headers


def login(user=USER, password=PASSWORD):
    s, v, _ = call("POST", "login", body={"username": user, "password": password})
    assert s == 200, (s, v)
    return v["token"]


def update_from(view):
    """The update that keeps the configuration `view` (GET config) as it is:
    secrets and deploy keys absent, so they are kept."""
    return {
        "version": view["version"],
        "accounts": {n: {"buckets": [{"name": b["name"]} for b in a["buckets"]]}
                     for n, a in view["accounts"].items()},
        "public_buckets": view["public_buckets"],
        "settings": view["settings"],
    }
