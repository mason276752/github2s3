"""Checks that the Durable Object design actually saves work, using the
`x-github2s3-stats` debug header (DEBUG_HEADERS=1): connection reuse, writes
without reads, cached reads, write coalescing and incremental fetches."""
import concurrent.futures as cf
import os, subprocess, sys, tempfile
import boto3
from botocore.config import Config

SP = sys.argv[1]
EP = os.environ.get("ENDPOINT", "http://127.0.0.1:8787")
secret = "".join(l for l in open(f"{SP}/keys/test_ed25519").read().splitlines() if not l.startswith("-----"))
s3 = boto3.client("s3", endpoint_url=EP, aws_access_key_id="alice", aws_secret_access_key=secret, region_name="refs--data--eff",
                  config=Config(s3={"addressing_style": "path"}, retries={"mode": "standard", "max_attempts": 8}, max_pool_connections=40))
REPO = f"{SP}/repos/alice/data.git"

def stats(resp):
    raw = resp["ResponseMetadata"]["HTTPHeaders"]["x-github2s3-stats"]
    return {k: int(v) for k, v in (kv.split("=") for kv in raw.split()) if k != "build"}

def delta(a, b):
    return {k: b[k] - a[k] for k in a}

passed = 0
def check(name, cond, detail=""):
    global passed
    if not cond:
        print(f"FAIL {name} {detail}"); sys.exit(1)
    passed += 1
    print(f"ok   {name}  {detail}")

base = stats(s3.put_object(Bucket="data", Key="warm.txt", Body=b"warm"))

# 1) writes: no ls-refs, no fetch, one push each, on a reused connection
for i in range(10):
    last = s3.put_object(Bucket="data", Key=f"seq/{i}.txt", Body=f"{i}".encode())
d = delta(base, stats(last))
check("10 PUTs: 10 pushes, no reads, no new SSH connections", d["pushes"] == 10 and d["ls-refs"] == 0 and d["fetches"] == 0 and d["connects"] == 0, d)

# 2) reads: one ls-refs per request (strong consistency), trees and metadata from cache
a = stats(s3.head_object(Bucket="data", Key="seq/3.txt"))
b = stats(s3.list_objects_v2(Bucket="data", Prefix="seq/"))
c = s3.get_object(Bucket="data", Key="seq/3.txt"); c["Body"].read()
d = delta(a, stats(c))
check("LIST + GET after writes: only ls-refs (+ at most one blob fetch)", d["ls-refs"] == 2 and d["fetches"] <= 1 and d["connects"] == 0, d)
# The stats header is produced before the front worker pulls the body, so
# compare the 2nd and 3rd GET to see the steady state.
c2 = s3.get_object(Bucket="data", Key="seq/3.txt"); c2["Body"].read()
c3 = s3.get_object(Bucket="data", Key="seq/3.txt"); body = c3["Body"].read()
d = delta(stats(c2), stats(c3))
check("repeated GET: no fetch (body from cache)", body == b"3" and d["fetches"] == 0, d)

# 3) group commit: 30 concurrent writers -> far fewer commits, nothing lost
before = int(subprocess.run(["git", "-C", REPO, "rev-list", "--count", "refs/data/eff"], capture_output=True, text=True).stdout)
with cf.ThreadPoolExecutor(30) as ex:
    list(ex.map(lambda i: s3.put_object(Bucket="data", Key=f"burst/{i:02}.txt", Body=f"b{i}".encode()), range(30)))
after = int(subprocess.run(["git", "-C", REPO, "rev-list", "--count", "refs/data/eff"], capture_output=True, text=True).stdout)
keys = [o["Key"] for o in s3.list_objects_v2(Bucket="data", Prefix="burst/")["Contents"]]
check("30 concurrent PUTs coalesced", len(keys) == 30 and after - before < 30, f"{after - before} commits for 30 writes")

# 4) an external `git push` is picked up incrementally (only changed trees fetched)
pre = stats(s3.head_object(Bucket="data", Key="warm.txt"))
with tempfile.TemporaryDirectory() as tmp:
    run = lambda *a: subprocess.run(["git", "-C", tmp, *a], check=True, capture_output=True)
    run("init", "-q"); run("fetch", "-q", "--depth=1", REPO, "refs/data/eff"); run("checkout", "-q", "FETCH_HEAD")
    run("config", "user.email", "x@x"); run("config", "user.name", "x")
    os.makedirs(f"{tmp}/ext", exist_ok=True); open(f"{tmp}/ext/new.txt", "w").write("external")
    run("add", "-A"); run("commit", "-qm", "external change"); run("push", "-q", REPO, "HEAD:refs/data/eff")
r = s3.get_object(Bucket="data", Key="ext/new.txt")
check("external push visible", r["Body"].read() == b"external")
d = delta(pre, stats(r))
# commit, then commit + changed trees (root, ext/) via `have <parent>`, then
# the new blob: 1 + 3 + 1 objects. The unchanged burst/ and seq/ trees are not sent.
check("external push fetched incrementally", d["fetched-objects"] <= 5 and d["fetches"] <= 3, d)

print(f"\nall {passed} efficiency checks passed")
