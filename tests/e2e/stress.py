import sys, os, time, hashlib, subprocess, concurrent.futures as cf
import boto3
from botocore.config import Config
SP = sys.argv[1]
secret = "".join(l for l in open(f"{SP}/keys/test_ed25519").read().splitlines() if not l.startswith("-----"))
s3 = boto3.client("s3", endpoint_url=os.environ.get("ENDPOINT", "http://127.0.0.1:8787"), aws_access_key_id="alice", aws_secret_access_key=secret,
                  region_name="refs--data--stress", config=Config(s3={"addressing_style": "path"}, retries={"mode": "standard", "max_attempts": 8}, max_pool_connections=20))
# 1) 12 concurrent writers on one ref: CAS + retry must not lose any write
t = time.time()
with cf.ThreadPoolExecutor(12) as ex:
    list(ex.map(lambda i: s3.put_object(Bucket="data", Key=f"c/{i:02}.txt", Body=f"v{i}".encode()), range(12)))
keys = [o["Key"] for o in s3.list_objects_v2(Bucket="data", Prefix="c/")["Contents"]]
log = subprocess.run(["git", "-C", f"{SP}/repos/alice/data.git", "rev-list", "--count", "refs/data/stress"], capture_output=True, text=True).stdout.strip()
# Concurrent writes are merged into fewer commits (group commit), none may be lost.
print(f"concurrent: {len(keys)}/12 keys present, {log} commits, {time.time()-t:.1f}s", "OK" if len(keys) == 12 and 1 <= int(log) <= 12 else "FAIL")
# 2) large single PUT / GET (no multipart)
big = os.urandom(30 * 1024 * 1024)
t = time.time(); s3.put_object(Bucket="data", Key="large.bin", Body=big); tp = time.time() - t
t = time.time(); got = s3.get_object(Bucket="data", Key="large.bin")["Body"].read(); tg = time.time() - t
print(f"30MiB put {tp:.1f}s get {tg:.1f}s", "OK" if hashlib.sha256(got).digest() == hashlib.sha256(big).digest() else "FAIL")
# 3) size limit enforced (MAX_OBJECT_SIZE=40MiB in dev.env)
try:
    s3.put_object(Bucket="data", Key="toolarge.bin", Body=b"\0" * (41 * 1024 * 1024)); print("limit: FAIL (accepted)")
except Exception as e:
    print("limit:", "OK" if "EntityTooLarge" in str(e) else f"FAIL {e}")
