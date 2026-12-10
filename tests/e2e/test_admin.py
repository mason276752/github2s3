"""End-to-end tests of the admin panel API (/__admin/*) against `wrangler dev`.

Run by run.sh after the S3 tests: it changes the configuration through the
API and checks that the front worker and the repository objects pick it up.
The environment sets ADMIN_SETUP_TOKEN=e2e-setup and ADMIN_CONFIG_TTL_SECS=1.
"""
import json, os, sys, time, urllib.error, urllib.request
import boto3, botocore
from botocore.config import Config

SP = sys.argv[1]
EP = os.environ.get("ENDPOINT", "http://127.0.0.1:8787")
key_text = lambda n: open(f"{SP}/keys/{n}").read()

passed = 0
def check(name, cond, detail=""):
    global passed
    if not cond:
        print(f"FAIL {name} {detail}"); sys.exit(1)
    passed += 1
    print(f"ok   {name}")

def call(method, route, token=None, body=None, headers=None):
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

def client(account, secret, region="auto"):
    return boto3.client("s3", endpoint_url=EP, aws_access_key_id=account, aws_secret_access_key=secret,
                        region_name=region, config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))

def s3_code(fn):
    try:
        fn()
        return "OK"
    except botocore.exceptions.ClientError as e:
        return e.response["Error"]["Code"]

def eventually(fn, want, secs=8):
    """Configuration changes reach every isolate within ADMIN_CONFIG_TTL_SECS."""
    deadline = time.time() + secs
    while True:
        got = fn()
        if got == want or time.time() > deadline:
            return got
        time.sleep(0.5)

def anon_get(path):
    try:
        with urllib.request.urlopen(f"{EP}/{path}") as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

# --- first-time setup ---------------------------------------------------------------
s, v, _ = call("GET", "status")
check("status before setup", s == 200 and v == {"setup_required": True, "setup_token_required": True}, v)
s, _, h = call("OPTIONS", "config", headers={"origin": "https://me.github.io",
                                             "access-control-request-method": "PUT",
                                             "access-control-request-headers": "authorization, content-type"})
check("CORS preflight", s == 204 and h["access-control-allow-origin"] == "*"
      and "authorization" in h["access-control-allow-headers"], dict(h))
check("config needs a session", call("GET", "config")[0] == 401)
check("login before setup", call("POST", "login", body={"username": "admin", "password": "password1"})[0] == 409)
check("setup without the setup token", call("POST", "setup", body={"username": "admin", "password": "password1"})[0] == 403)
s, v, _ = call("POST", "setup", body={"username": "admin", "password": "short", "setup_token": "e2e-setup"})
check("setup refuses a short password", s == 400, v)
s, v, _ = call("POST", "setup", body={"username": "admin", "password": "password1", "setup_token": "e2e-setup"})
check("setup", s == 200 and v["token"] and v["username"] == "admin", v)
check("status after setup", call("GET", "status")[1]["setup_required"] is False)

# --- sign in ----------------------------------------------------------------------------
check("wrong password", call("POST", "login", body={"username": "admin", "password": "nope-nope"})[0] == 401)
s, v, _ = call("POST", "login", body={"username": "admin", "password": "password1"})
check("login", s == 200, v)
tok = v["token"]
s, cfg, _ = call("GET", "config", tok)
check("config view", s == 200 and cfg["version"] == 0 and cfg["accounts"] == {}, cfg)
check("environment accounts listed", sorted(cfg["env"]["accounts"]) == ["alice", "bob", "carol", "dave"], cfg["env"])
check("environment settings listed", cfg["env"]["settings"].get("RESTRICT_BUCKETS") == "1", cfg["env"]["settings"])
check("signed S3 requests are not admin requests",
      s3_code(lambda: client("alice", key_text("test_ed25519")).get_object(Bucket="__admin", Key="status")) == "AccessDenied")

# --- accounts: override dave's secret ---------------------------------------------------
dave_old = client("dave", "dave-secret")
check("env account works", s3_code(lambda: dave_old.list_objects_v2(Bucket="store")) == "OK")
s, v, _ = call("PUT", "config", tok, {"version": 0, "accounts": {
    "dave": {"token": "tok-dave", "secret": "dave-admin-secret", "buckets": ["store"]}}})
check("save an account", s == 200 and v["version"] == 1, v)
check("secrets are write-only", "dave-admin-secret" not in json.dumps(v) and "tok-dave" not in json.dumps(v))
check("token hint only", v["accounts"]["dave"]["token"] == {"set": True, "hint": "…"}, v["accounts"]["dave"])
dave_new = client("dave", "dave-admin-secret")
check("new secret accepted", eventually(lambda: s3_code(lambda: dave_new.list_objects_v2(Bucket="store")), "OK") == "OK")
check("overridden secret refused",
      eventually(lambda: s3_code(lambda: dave_old.list_objects_v2(Bucket="store")), "SignatureDoesNotMatch") == "SignatureDoesNotMatch")
put = dave_new.put_object(Bucket="store", Key="admin/hello.txt", Body=b"from the panel")
check("write with the panel account", dave_new.get_object(Bucket="store", Key="admin/hello.txt")["Body"].read() == b"from the panel")
check("stale version refused", call("PUT", "config", tok, {"version": 0})[0] == 409)

# --- settings and public buckets ---------------------------------------------------------
alice = client("alice", key_text("test_ed25519"))
check("RESTRICT_BUCKETS from the environment", s3_code(lambda: alice.list_objects_v2(Bucket="other")) == "AccessDenied")
s, v, _ = call("PUT", "config", tok, {"version": 1,
    "accounts": {"dave": {"buckets": ["store"]}},  # secrets absent: kept
    "settings": {"RESTRICT_BUCKETS": "0"},
    "public_buckets": {"adminpub": {"repo": "alice/data"}}})
check("save settings and a public bucket", s == 200 and v["version"] == 2, v)
check("setting applies", eventually(lambda: s3_code(lambda: alice.list_objects_v2(Bucket="other")), "OK") == "OK")
check("kept secret still works", s3_code(lambda: dave_new.list_objects_v2(Bucket="store")) == "OK")
check("public bucket from the panel", eventually(lambda: anon_get("adminpub/docs/readme.txt"), (200, b"hello\n")) == (200, b"hello\n"))
s, v, _ = call("PUT", "config", tok, {"version": 2, "settings": {"GIT_TRANSPORT": "pigeon"}})
check("invalid configuration refused", s == 400 and "GIT_TRANSPORT" in v["error"], v)
s, v, _ = call("PUT", "config", tok, {"version": 2, "settings": {"ADMIN": "off"}})
check("ADMIN settings stay in the environment", s == 400, v)

# --- back to the environment ---------------------------------------------------------------
s, v, _ = call("PUT", "config", tok, {"version": 2})
check("clear the stored configuration", s == 200 and v["version"] == 3 and v["accounts"] == {}, v)
check("environment account again", eventually(lambda: s3_code(lambda: dave_old.list_objects_v2(Bucket="store")), "OK") == "OK")
check("environment setting again", eventually(lambda: s3_code(lambda: alice.list_objects_v2(Bucket="other")), "AccessDenied") == "AccessDenied")
check("public bucket removed", eventually(lambda: anon_get("adminpub/docs/readme.txt")[0], 403) == 403)

# --- administrator ---------------------------------------------------------------------------
s, v, _ = call("POST", "password", tok, {"current_password": "password1", "username": "root", "password": "password2"})
check("change credentials", s == 200 and v["username"] == "root", v)
check("old session revoked", call("GET", "config", tok)[0] == 401)
tok = v["token"]
check("new session works", call("GET", "config", tok)[1]["username"] == "root")
check("new password", call("POST", "login", body={"username": "root", "password": "password2"})[0] == 200)
check("logout", call("POST", "logout", tok)[0] == 204 and call("GET", "config", tok)[0] == 401)
s, v, _ = call("POST", "setup", body={"username": "admin", "password": "password3", "setup_token": "e2e-setup"})
check("reset with the setup token", s == 200 and call("POST", "login", body={"username": "admin", "password": "password3"})[0] == 200, v)
for _ in range(5):
    call("POST", "login", body={"username": "admin", "password": "wrong-password"})
check("lockout after failed logins", call("POST", "login", body={"username": "admin", "password": "password3"})[0] == 429)

print(f"\nall {passed} admin checks passed")
