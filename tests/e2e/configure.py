"""Configure the e2e Worker through the admin API: first-time setup, then the
accounts and public buckets the S3 tests use. Run by run.sh before them."""
import sys, time
import boto3, botocore
from botocore.config import Config
from admin_api import EP, PASSWORD, SETUP_TOKEN, USER, call

work = sys.argv[1]
key = lambda n: open(f"{work}/keys/{n}").read()
single = lambda t: "".join(l for l in t.strip().splitlines() if not l.startswith("-----"))

s, v, _ = call("POST", "setup", body={"username": USER, "password": PASSWORD, "setup_token": SETUP_TOKEN})
assert s == 200, (s, v)
config = {
    "version": 0,
    # RESTRICT_BUCKETS=1: each account may only use its buckets (alice/other exists but is not listed).
    "accounts": {
        "alice": {"key": key("test_ed25519"), "buckets": ["data", "nope"]},
        "bob": {"key": key("test_rsa_pem"), "buckets": ["store"]},
        "carol": {"key": single(key("test_ecdsa")), "buckets": ["store"]},
        "dave": {"token": "tok-dave", "secret": "dave-secret", "buckets": ["store"]},
    },
    "public_buckets": {
        "pub": {"repo": "alice/data"},
        "bobpub": {"repo": "bob/store"},
        "pubx": {"repo": "alice/data", "ref": "refs/data/xxx", "list": True},
    },
}
s, v, _ = call("PUT", "config", v["token"], config)
assert s == 200 and v["version"] == 1 and v["error"] is None, (s, v)
print("configured through the admin API (version 1)")

# Workers pick the change up within ADMIN_CONFIG_TTL_SECS: wait until a signed request works.
alice = boto3.client("s3", endpoint_url=EP, aws_access_key_id="alice",
                     aws_secret_access_key=key("test_ed25519"), region_name="auto",
                     config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
for _ in range(40):
    try:
        alice.list_objects_v2(Bucket="data")
        break
    except botocore.exceptions.ClientError:
        time.sleep(0.25)
else:
    sys.exit("the configuration did not take effect")
