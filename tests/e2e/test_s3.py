"""End-to-end tests for github2s3 using boto3 against `wrangler dev`. Run via run.sh."""
import hashlib, io, os, subprocess, sys, time, urllib.request, json
import boto3, botocore
from botocore.config import Config
from boto3.s3.transfer import TransferConfig

SP = sys.argv[1]
EP = os.environ.get("ENDPOINT", "http://127.0.0.1:8787")
REPOS = f"{SP}/repos"
key_text = lambda n: open(f"{SP}/keys/{n}").read()
single = lambda t: "".join(l for l in t.strip().splitlines() if not l.startswith("-----"))

def client(account, secret, region="auto", **cfg):
    return boto3.client("s3", endpoint_url=EP, aws_access_key_id=account, aws_secret_access_key=secret,
                        region_name=region, config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}, **cfg))

def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout.strip()

passed = 0
def check(name, cond, detail=""):
    global passed
    if not cond:
        print(f"FAIL {name} {detail}"); sys.exit(1)
    passed += 1
    print(f"ok   {name}")

def expect_error(name, code, fn):
    try:
        fn()
    except botocore.exceptions.ClientError as e:
        got = e.response["Error"]["Code"]
        check(name, got == code, f"got {got}: {e}")
        return
    check(name, False, "no error raised")

ALICE_PEM = key_text("test_ed25519")
alice = client("alice", ALICE_PEM)
data_repo = f"{REPOS}/alice/data.git"

# --- reading pre-existing git content -------------------------------------
r = alice.list_objects_v2(Bucket="data")
keys = {o["Key"]: o for o in r.get("Contents", [])}
check("list seeded repo", set(keys) == {"docs/readme.txt", "link", "run.sh"}, keys.keys())
check("sizes from git", keys["docs/readme.txt"]["Size"] == 6 and keys["run.sh"]["Size"] == 18, keys)
check("etag is md5", keys["docs/readme.txt"]["ETag"] == '"%s"' % hashlib.md5(b"hello\n").hexdigest())
o = alice.get_object(Bucket="data", Key="docs/readme.txt")
check("get seeded object", o["Body"].read() == b"hello\n" and o["ContentType"] == "text/plain", o["ContentType"])
check("version id is commit", o["VersionId"] == git(data_repo, "rev-parse", "main"))

# --- secret forms: single-line body and PEM with trailing newline ------------
check("single-line secret", len(client("alice", single(ALICE_PEM)).list_objects_v2(Bucket="data")["Contents"]) == 3)
check("PEM without trailing newline", len(client("alice", ALICE_PEM.strip()).list_objects_v2(Bucket="data")["Contents"]) == 3)
expect_error("wrong secret rejected", "SignatureDoesNotMatch", lambda: client("alice", "nope").list_objects_v2(Bucket="data"))
expect_error("unknown account rejected", "InvalidAccessKeyId", lambda: client("mallory", "x").list_objects_v2(Bucket="data"))
expect_error("missing repo", "NoSuchBucket", lambda: alice.list_objects_v2(Bucket="nope"))
expect_error("missing key", "NoSuchKey", lambda: alice.get_object(Bucket="data", Key="nope.txt"))

# --- writes become commits ----------------------------------------------------
before = int(git(data_repo, "rev-list", "--count", "main"))
body = os.urandom(100_000)
r = alice.put_object(Bucket="data", Key="photos/2024/a b+c.bin", Body=body, ContentType="application/x-test")
check("put etag", r["ETag"] == '"%s"' % hashlib.md5(body).hexdigest(), r["ETag"])
check("put made one commit", int(git(data_repo, "rev-list", "--count", "main")) == before + 1)
check("commit message", git(data_repo, "log", "-1", "--format=%s", "main") == "PutObject photos/2024/a b+c.bin")
check("blob content in git", subprocess.run(["git", "-C", data_repo, "cat-file", "blob", "main:photos/2024/a b+c.bin"], capture_output=True).stdout == body)
check("round trip", alice.get_object(Bucket="data", Key="photos/2024/a b+c.bin")["Body"].read() == body)
h = alice.head_object(Bucket="data", Key="photos/2024/a b+c.bin")
check("head size", h["ContentLength"] == len(body), h)
rng = alice.get_object(Bucket="data", Key="photos/2024/a b+c.bin", Range="bytes=10-19")
check("range get", rng["Body"].read() == body[10:20] and rng["ContentRange"] == f"bytes 10-19/{len(body)}")
alice.put_object(Bucket="data", Key="photos/2024/a b+c.bin", Body=body)
check("identical put is a no-op commit", int(git(data_repo, "rev-list", "--count", "main")) == before + 1)
alice.put_object(Bucket="data", Key="run.sh", Body=b"#!/bin/sh\necho changed\n")
check("exec bit preserved", git(data_repo, "ls-tree", "main", "run.sh").startswith("100755"))
alice.put_object(Bucket="data", Key="empty.txt", Body=b"")
check("empty object", alice.get_object(Bucket="data", Key="empty.txt")["Body"].read() == b"")

# --- listing semantics --------------------------------------------------------
r = alice.list_objects_v2(Bucket="data", Delimiter="/")
check("delimiter root", [p["Prefix"] for p in r["CommonPrefixes"]] == ["docs/", "photos/"] and [o["Key"] for o in r["Contents"]] == ["empty.txt", "link", "run.sh"], r)
r = alice.list_objects_v2(Bucket="data", Prefix="photos/", Delimiter="/")
check("delimiter nested", [p["Prefix"] for p in r["CommonPrefixes"]] == ["photos/2024/"])
for i in range(5):
    alice.put_object(Bucket="data", Key=f"page/{i}.txt", Body=str(i).encode())
pages = list(alice.get_paginator("list_objects_v2").paginate(Bucket="data", Prefix="page/", PaginationConfig={"PageSize": 2}))
check("v2 pagination", [o["Key"] for p in pages for o in p.get("Contents", [])] == [f"page/{i}.txt" for i in range(5)] and len(pages) == 3)
pages = list(alice.get_paginator("list_objects").paginate(Bucket="data", Prefix="page/", PaginationConfig={"PageSize": 2}))
check("v1 pagination", [o["Key"] for p in pages for o in p.get("Contents", [])] == [f"page/{i}.txt" for i in range(5)])

# --- copy / delete ----------------------------------------------------------------
alice.copy_object(Bucket="data", Key="copied.txt", CopySource={"Bucket": "data", "Key": "docs/readme.txt"})
check("copy", alice.get_object(Bucket="data", Key="copied.txt")["Body"].read() == b"hello\n")
alice.delete_object(Bucket="data", Key="copied.txt")
expect_error("deleted", "NoSuchKey", lambda: alice.head_object(Bucket="data", Key="copied.txt") if False else alice.get_object(Bucket="data", Key="copied.txt"))
n = int(git(data_repo, "rev-list", "--count", "main"))
alice.delete_object(Bucket="data", Key="does/not/exist")
check("deleting missing key makes no commit", int(git(data_repo, "rev-list", "--count", "main")) == n)
r = alice.delete_objects(Bucket="data", Delete={"Objects": [{"Key": f"page/{i}.txt"} for i in range(5)]})
check("multi delete", len(r["Deleted"]) == 5 and int(git(data_repo, "rev-list", "--count", "main")) == n + 1)
check("empty dir removed", "page" not in git(data_repo, "ls-tree", "--name-only", "main"))

# --- conditional writes and file/dir conflicts --------------------------------------
expect_error("if-none-match", "PreconditionFailed", lambda: alice.put_object(Bucket="data", Key="docs/readme.txt", Body=b"x", IfNoneMatch="*"))
expect_error("file/dir conflict", "InvalidArgument", lambda: alice.put_object(Bucket="data", Key="docs", Body=b"x"))
expect_error(".git path rejected", "InvalidArgument", lambda: alice.put_object(Bucket="data", Key="a/.git/config", Body=b"x"))

# --- presigned URL ---------------------------------------------------------------------
url = alice.generate_presigned_url("get_object", Params={"Bucket": "data", "Key": "docs/readme.txt"}, ExpiresIn=60)
check("presigned get", urllib.request.urlopen(url).read() == b"hello\n")

# --- arbitrary refs as regions ("--" for '/') ---------------------------------------
xxx = client("alice", ALICE_PEM, region="refs--data--xxx")
xxx.put_object(Bucket="data", Key="hello.txt", Body=b"in a custom ref")
check("custom ref created", git(data_repo, "cat-file", "blob", "refs/data/xxx:hello.txt") == "in a custom ref")
check("custom ref is a root commit", git(data_repo, "rev-list", "--count", "refs/data/xxx") == "1")
check("custom ref isolated", [o["Key"] for o in xxx.list_objects_v2(Bucket="data")["Contents"]] == ["hello.txt"])
feat = client("alice", ALICE_PEM, region="feature--x")
feat.put_object(Bucket="data", Key="f.txt", Body=b"f")
check("branch with slash", git(data_repo, "cat-file", "blob", "refs/heads/feature/x:f.txt") == "f")
expect_error("delete non-empty bucket", "BucketNotEmpty", lambda: feat.delete_bucket(Bucket="data"))
feat.delete_object(Bucket="data", Key="f.txt")
feat.delete_bucket(Bucket="data")
check("delete empty bucket deletes ref", "feature/x" not in git(data_repo, "branch", "--list"))
nb = client("alice", ALICE_PEM, region="newbranch")
nb.create_bucket(Bucket="data")
check("create bucket creates ref", git(data_repo, "rev-parse", "--verify", "-q", "refs/heads/newbranch") != "")

# --- multipart upload ----------------------------------------------------------------
big = os.urandom(12 * 1024 * 1024 + 123)
alice.upload_fileobj(io.BytesIO(big), "data", "big/blob.bin",
                     Config=TransferConfig(multipart_threshold=5 * 1024 * 1024, multipart_chunksize=5 * 1024 * 1024, use_threads=False))
check("multipart content in git", subprocess.run(["git", "-C", data_repo, "cat-file", "blob", "main:big/blob.bin"], capture_output=True).stdout == big)
check("multipart part refs cleaned", git(data_repo, "for-each-ref", "refs/s3-multipart/") == "")
got = alice.get_object(Bucket="data", Key="big/blob.bin")["Body"].read()
check("multipart round trip", hashlib.sha256(got).digest() == hashlib.sha256(big).digest())
mp = alice.create_multipart_upload(Bucket="data", Key="aborted.bin")
alice.upload_part(Bucket="data", Key="aborted.bin", UploadId=mp["UploadId"], PartNumber=1, Body=b"x" * 1000)
parts = alice.list_parts(Bucket="data", Key="aborted.bin", UploadId=mp["UploadId"])["Parts"]
check("list parts", len(parts) == 1 and parts[0]["Size"] == 1000)
ups = alice.list_multipart_uploads(Bucket="data").get("Uploads", [])
check("list uploads", [u["Key"] for u in ups] == ["aborted.bin"], ups)
alice.abort_multipart_upload(Bucket="data", Key="aborted.bin", UploadId=mp["UploadId"])
check("abort cleans refs", git(data_repo, "for-each-ref", "refs/s3-multipart/") == "")

# --- other key types -------------------------------------------------------------------
bob = client("bob", key_text("test_rsa_pem"))
bob.put_object(Bucket="store", Key="x.txt", Body=b"rsa")
check("RSA (PKCS#1 PEM) account", bob.get_object(Bucket="store", Key="x.txt")["Body"].read() == b"rsa")
carol = client("carol", single(key_text("test_ecdsa")), region="us-east-1")
carol.put_object(Bucket="store", Key="y.txt", Body=b"ecdsa")
check("ECDSA account, us-east-1 = default branch", git(f"{REPOS}/carol/store.git", "cat-file", "blob", "main:y.txt") == "ecdsa")

# --- repository integrity --------------------------------------------------------------
for repo in [data_repo, f"{REPOS}/bob/store.git", f"{REPOS}/carol/store.git"]:
    r = subprocess.run(["git", "-C", repo, "fsck", "--strict", "--no-dangling"], capture_output=True, text=True)
    check(f"git fsck --strict {repo.split('/repos/')[1]}", r.returncode == 0, r.stdout + r.stderr)

print(f"\nall {passed} checks passed")
