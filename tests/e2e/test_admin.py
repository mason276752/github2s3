"""End-to-end tests of the admin panel API (/__admin/*) against `wrangler dev`.

Run by run.sh after the S3 tests, on the configuration configure.py made: it
changes accounts, deploy keys, settings and public buckets through the API
and checks that the front worker and the repository objects pick them up.
The environment sets ADMIN_SETUP_TOKEN=e2e-setup and ADMIN_CONFIG_TTL_SECS=1.
"""
import json, os, subprocess, sys, time, urllib.error, urllib.request
import boto3, botocore
from botocore.config import Config
from admin_api import EP, PASSWORD, SETUP_TOKEN, USER, call, login, update_from

SP = sys.argv[1]
key_text = lambda n: open(f"{SP}/keys/{n}").read()

passed = 0
def check(name, cond, detail=""):
    global passed
    if not cond:
        print(f"FAIL {name} {detail}"); sys.exit(1)
    passed += 1
    print(f"ok   {name}")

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

# --- sign in ------------------------------------------------------------------------------
s, v, _ = call("GET", "status")
check("status after setup", s == 200 and v == {"setup_required": False, "setup_token_required": True}, v)
s, _, h = call("OPTIONS", "config", headers={"origin": "https://me.github.io",
                                             "access-control-request-method": "PUT",
                                             "access-control-request-headers": "authorization, content-type"})
check("CORS preflight", s == 204 and h["access-control-allow-origin"] == "*"
      and "authorization" in h["access-control-allow-headers"], dict(h))
check("config needs a session", call("GET", "config")[0] == 401)
check("setup again needs the setup token", call("POST", "setup", body={"username": "evil", "password": "password9"})[0] == 403)
check("wrong password", call("POST", "login", body={"username": USER, "password": "nope-nope"})[0] == 401)
tok = login()
s, cfg, _ = call("GET", "config", tok)
check("config view", s == 200 and cfg["version"] == 1 and sorted(cfg["accounts"]) == ["alice", "bob", "carol", "dave"], cfg)
check("environment settings listed", cfg["env"]["settings"].get("RESTRICT_BUCKETS") == "1", cfg["env"])
check("secrets are write-only", "dave-secret" not in json.dumps(cfg) and "tok-dave" not in json.dumps(cfg)
      and "PRIVATE KEY" not in json.dumps(cfg))
check("public key shown", cfg["accounts"]["alice"]["key"]["public_key"].startswith("ssh-ed25519 AAAA"), cfg["accounts"]["alice"])
check("signed S3 requests are not admin requests",
      s3_code(lambda: client("alice", key_text("test_ed25519")).get_object(Bucket="__admin", Key="status")) == "AccessDenied")

def put(update):
    s, v, _ = call("PUT", "config", tok, update)
    return s, v

# --- an account's secret --------------------------------------------------------------------
dave_old = client("dave", "dave-secret")
u = update_from(cfg)
u["accounts"]["dave"]["secret"] = "dave-admin-secret"
s, cfg = put(u)
check("change a secret", s == 200 and cfg["version"] == 2, cfg)
dave_new = client("dave", "dave-admin-secret")
check("new secret accepted", eventually(lambda: s3_code(lambda: dave_new.list_objects_v2(Bucket="store")), "OK") == "OK")
check("old secret refused",
      eventually(lambda: s3_code(lambda: dave_old.list_objects_v2(Bucket="store")), "SignatureDoesNotMatch") == "SignatureDoesNotMatch")
dave_new.put_object(Bucket="store", Key="admin/hello.txt", Body=b"from the panel")
check("write with the new secret", dave_new.get_object(Bucket="store", Key="admin/hello.txt")["Body"].read() == b"from the panel")
check("stale version refused", call("PUT", "config", tok, {"version": 1})[0] == 409)

# --- a deploy key for one repository ----------------------------------------------------------
# A new key that only this bucket has: sshd's log shows which key the Worker used.
deploy = f"{SP}/keys/deploy_other"
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "deploy-other", "-f", deploy], check=True)
with open(f"{SP}/sshd/authorized_keys", "a") as f:
    f.write(open(f"{deploy}.pub").read())
fingerprint = subprocess.run(["ssh-keygen", "-lf", f"{deploy}.pub"], capture_output=True, text=True, check=True).stdout.split()[1]
u = update_from(cfg)
u["accounts"]["alice"]["buckets"].append({"name": "other", "key": key_text("deploy_other")})
s, cfg = put(u)
check("add a bucket with a deploy key", s == 200 and cfg["accounts"]["alice"]["buckets"][-1]["key"]["fingerprint"] == fingerprint,
      cfg["accounts"]["alice"])
alice_deploy = client("alice", key_text("deploy_other"))
alice = client("alice", key_text("test_ed25519"))
check("deploy key signs for its bucket", eventually(lambda: s3_code(lambda: alice_deploy.list_objects_v2(Bucket="other")), "OK") == "OK")
check("deploy key refused for another bucket", s3_code(lambda: alice_deploy.list_objects_v2(Bucket="data")) == "SignatureDoesNotMatch")
check("account key signs for every bucket", s3_code(lambda: alice.list_objects_v2(Bucket="other")) == "OK")
alice_deploy.put_object(Bucket="other", Key="deploy.txt", Body=b"pushed with the deploy key")
log = open(f"{SP}/sshd/sshd.log").read()
check("the push used the repository's deploy key", f"ED25519 {fingerprint}" in log or fingerprint in log, fingerprint)
check("written", alice.get_object(Bucket="other", Key="deploy.txt")["Body"].read() == b"pushed with the deploy key")
check("ListBuckets with a deploy key", [b["Name"] for b in alice_deploy.list_buckets()["Buckets"]] == ["data", "nope", "other"])

# --- a deploy key generated on the server ------------------------------------------------------
u = update_from(cfg)
for b in u["accounts"]["alice"]["buckets"]:
    if b["name"] == "other":
        b["generate"] = True
s, cfg = put(u)
gen = cfg.get("generated") or []
check("generate a deploy key", s == 200 and len(gen) == 1 and gen[0]["bucket"] == "other"
      and gen[0]["public_key"].startswith("ssh-ed25519 ") and gen[0]["generated"] is True, cfg)
check("the private key is not handed out", "PRIVATE KEY" not in json.dumps(cfg))
with open(f"{SP}/sshd/authorized_keys", "a") as f:
    f.write(gen[0]["public_key"] + "\n")  # what you paste into GitHub's deploy keys
check("the replaced deploy key no longer signs",
      eventually(lambda: s3_code(lambda: alice_deploy.list_objects_v2(Bucket="other")), "SignatureDoesNotMatch") == "SignatureDoesNotMatch")
alice.put_object(Bucket="other", Key="generated.txt", Body=b"pushed with a generated key")
check("the push used the generated key", gen[0]["fingerprint"] in open(f"{SP}/sshd/sshd.log").read(), gen[0]["fingerprint"])
check("written with it", alice.get_object(Bucket="other", Key="generated.txt")["Body"].read() == b"pushed with a generated key")

# --- settings and public buckets ---------------------------------------------------------
u = update_from(cfg)
u["accounts"]["alice"]["buckets"] = [b for b in u["accounts"]["alice"]["buckets"] if b["name"] != "other"]
s, cfg = put(u)
check("remove the bucket", s == 200, cfg)
check("unlisted again", eventually(lambda: s3_code(lambda: alice.list_objects_v2(Bucket="other")), "AccessDenied") == "AccessDenied")
u = update_from(cfg)
u["settings"] = {"RESTRICT_BUCKETS": "0"}
u["public_buckets"]["adminpub"] = {"repo": "alice/data"}
s, cfg = put(u)
check("save settings and a public bucket", s == 200, cfg)
check("setting applies", eventually(lambda: s3_code(lambda: alice.list_objects_v2(Bucket="other")), "OK") == "OK")
check("kept secret still works", s3_code(lambda: dave_new.list_objects_v2(Bucket="store")) == "OK")
check("public bucket from the panel", eventually(lambda: anon_get("adminpub/docs/readme.txt"), (200, b"hello\n")) == (200, b"hello\n"))
u = update_from(cfg)
u["settings"] = {"GIT_TRANSPORT": "pigeon"}
s, v = put(u)
check("invalid configuration refused", s == 400 and "GIT_TRANSPORT" in v["error"], v)
u["settings"] = {"ADMIN_SETUP_TOKEN": "x"}
check("ADMIN settings stay in the environment", put(u)[0] == 400)
u = update_from(cfg)
u["accounts"]["dave"]["secret"] = ""
s, v = put(u)
check("a token-only account keeps a secret", s == 400, v)

# --- back to what configure.py set -------------------------------------------------------------
u = update_from(cfg)
u["accounts"]["dave"]["secret"] = "dave-secret"
u["settings"] = {}
del u["public_buckets"]["adminpub"]
s, cfg = put(u)
check("restore", s == 200, cfg)
check("restored secret", eventually(lambda: s3_code(lambda: dave_old.list_objects_v2(Bucket="store")), "OK") == "OK")
check("restored setting", eventually(lambda: s3_code(lambda: alice.list_objects_v2(Bucket="other")), "AccessDenied") == "AccessDenied")
check("public bucket removed", eventually(lambda: anon_get("adminpub/docs/readme.txt")[0], 403) == 403)

# --- administrator ----------------------------------------------------------------------------
s, v, _ = call("POST", "password", tok, {"current_password": PASSWORD, "username": "root", "password": "password2"})
check("change credentials", s == 200 and v["username"] == "root", v)
check("old session revoked", call("GET", "config", tok)[0] == 401)
tok = v["token"]
check("new session works", call("GET", "config", tok)[1]["username"] == "root")
check("logout", call("POST", "logout", tok)[0] == 204 and call("GET", "config", tok)[0] == 401)
s, v, _ = call("POST", "setup", body={"username": USER, "password": PASSWORD, "setup_token": SETUP_TOKEN})
check("reset with the setup token", s == 200 and login() and True, v)
for _ in range(5):
    call("POST", "login", body={"username": USER, "password": "wrong-password"})
check("lockout after failed logins", call("POST", "login", body={"username": USER, "password": PASSWORD})[0] == 429)

print(f"\nall {passed} admin checks passed")
