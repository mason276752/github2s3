"""End-to-end tests for github2s3 using boto3 against `wrangler dev`. Run via run.sh."""
import hashlib, io, os, subprocess, sys, time, urllib.error, urllib.request, json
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

blob_id = lambda repo, rev: git(repo, "rev-parse", rev)
etag_of = lambda data: '"%s"' % hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
source = lambda r: r["ResponseMetadata"]["HTTPHeaders"].get("x-github2s3-source")
do_stats = lambda r: dict(kv.split("=") for kv in r["ResponseMetadata"]["HTTPHeaders"]["x-github2s3-stats"].split())
GH = os.environ["GH_ENDPOINT"]
gh_stats = lambda: json.load(urllib.request.urlopen(f"{GH}/__stats"))

ALICE_PEM = key_text("test_ed25519")
alice = client("alice", ALICE_PEM)
data_repo = f"{REPOS}/alice/data.git"

# --- reading pre-existing git content -------------------------------------
r = alice.list_objects_v2(Bucket="data")
keys = {o["Key"]: o for o in r.get("Contents", [])}
check("list seeded repo", set(keys) == {"docs/readme.txt", "link", "run.sh"}, keys.keys())
check("sizes from git", keys["docs/readme.txt"]["Size"] == 6 and keys["run.sh"]["Size"] == 18, keys)
check("etag is the blob id", keys["docs/readme.txt"]["ETag"] == '"%s"' % blob_id(data_repo, "main:docs/readme.txt"))
o = alice.get_object(Bucket="data", Key="docs/readme.txt")
check("get seeded object", o["Body"].read() == b"hello\n" and o["ContentType"] == "text/plain; charset=utf-8", o["ContentType"])
check("version id is commit", o["VersionId"] == git(data_repo, "rev-parse", "main"))

# --- secret forms: single-line body and PEM with trailing newline ------------
check("single-line secret", len(client("alice", single(ALICE_PEM)).list_objects_v2(Bucket="data")["Contents"]) == 3)
check("PEM without trailing newline", len(client("alice", ALICE_PEM.strip()).list_objects_v2(Bucket="data")["Contents"]) == 3)
expect_error("wrong secret rejected", "SignatureDoesNotMatch", lambda: client("alice", "nope").list_objects_v2(Bucket="data"))
# Bad signatures stop at the front worker: the repository's Durable Object
# (which adds x-github2s3-stats to every response) never sees them.
try:
    client("alice", "nope").list_objects_v2(Bucket="brand-new-name")
    check("forged request rejected at the edge", False, "accepted")
except botocore.exceptions.ClientError as e:
    check("forged request rejected at the edge", e.response["Error"]["Code"] == "SignatureDoesNotMatch"
          and "x-github2s3-stats" not in e.response["ResponseMetadata"]["HTTPHeaders"], e.response["ResponseMetadata"]["HTTPHeaders"])
expect_error("bucket not in the allowlist", "AccessDenied", lambda: alice.list_objects_v2(Bucket="other"))
expect_error("allowlist applies to writes", "AccessDenied", lambda: alice.put_object(Bucket="other", Key="x.txt", Body=b"x"))
check("listed buckets", [b["Name"] for b in alice.list_buckets()["Buckets"]] == ["data", "nope"])
expect_error("unknown account rejected", "InvalidAccessKeyId", lambda: client("mallory", "x").list_objects_v2(Bucket="data"))
expect_error("missing repo", "NoSuchBucket", lambda: alice.list_objects_v2(Bucket="nope"))
expect_error("missing key", "NoSuchKey", lambda: alice.get_object(Bucket="data", Key="nope.txt"))

# --- writes become commits ----------------------------------------------------
before = int(git(data_repo, "rev-list", "--count", "main"))
body = os.urandom(100_000)
r = alice.put_object(Bucket="data", Key="photos/2024/a b+c.bin", Body=body, ContentType="application/x-test")
check("put etag", r["ETag"] == etag_of(body), r["ETag"])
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
expect_error("copy from a bucket not in the allowlist", "AccessDenied",
             lambda: alice.copy_object(Bucket="data", Key="stolen.txt", CopySource={"Bucket": "other", "Key": "x.txt"}))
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
check("multipart etag = blob id", alice.head_object(Bucket="data", Key="big/blob.bin")["ETag"] == etag_of(big))
mp = alice.create_multipart_upload(Bucket="data", Key="mp2.bin")
p1 = alice.upload_part(Bucket="data", Key="mp2.bin", UploadId=mp["UploadId"], PartNumber=1, Body=b"a" * 1000)
p2 = alice.upload_part(Bucket="data", Key="mp2.bin", UploadId=mp["UploadId"], PartNumber=2, Body=b"bc")
done = alice.complete_multipart_upload(Bucket="data", Key="mp2.bin", UploadId=mp["UploadId"],
                                       MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": p1["ETag"]}, {"PartNumber": 2, "ETag": p2["ETag"]}]})
check("complete etag = blob id", done["ETag"] == etag_of(b"a" * 1000 + b"bc"), done["ETag"])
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

# --- transports: raw downloads, smart HTTP, edge cache -----------------------------------
s0 = gh_stats()
alice.put_object(Bucket="data", Key="t/raw.txt", Body=b"0123456789")
r = alice.get_object(Bucket="data", Key="t/raw.txt")
check("public repo: body from the raw host", r["Body"].read() == b"0123456789" and source(r) == "raw", source(r))
s1 = gh_stats()
check("raw host was asked", s1.get("raw GET alice", 0) > s0.get("raw GET alice", 0))
check("public repo: reads over smart HTTP", s1.get("git-upload-pack POST alice", 0) > s0.get("git-upload-pack POST alice", 0))
r = alice.get_object(Bucket="data", Key="t/raw.txt")
check("repeated GET: cache or raw, never git", r["Body"].read() == b"0123456789" and source(r) in ("cache", "raw"), source(r))
r = alice.get_object(Bucket="data", Key="t/raw.txt", Range="bytes=2-4")
check("range without git", r["Body"].read() == b"234" and r["ContentRange"] == "bytes 2-4/10" and source(r) != "repo", r.get("ContentRange"))
r = alice.get_object(Bucket="data", Key="t/raw.txt", Range="bytes=-3")
check("suffix range", r["Body"].read() == b"789" and r["ContentRange"] == "bytes 7-9/10", r.get("ContentRange"))
expect_error("unsatisfiable range", "InvalidRange", lambda: alice.get_object(Bucket="data", Key="t/raw.txt", Range="bytes=50-60"))
alice.put_object(Bucket="data", Key="t/sized.txt", Body=b"x" * 123)
alice.put_object(Bucket="data", Key="t/sized.txt", Body=b"y" * 77)
h = alice.head_object(Bucket="data", Key="t/sized.txt")
check("head after overwrite", h["ContentLength"] == 77 and h["ETag"] == etag_of(b"y" * 77), h)

bob.put_object(Bucket="store", Key="p.txt", Body=b"private")
r = bob.get_object(Bucket="store", Key="p.txt")
check("private repo, no token: body from git", r["Body"].read() == b"private" and source(r) in ("repo", "cache"), source(r))
check("private repo, no token: raw refused", gh_stats().get("raw GET bob", 0) >= 1)

dave = client("dave", "dave-secret")
r = dave.put_object(Bucket="store", Key="https.txt", Body=b"over https")
check("token account: push over HTTPS", gh_stats().get("git-receive-pack POST dave", 0) >= 1)
check("token account: no SSH connection", do_stats(r)["connects"] == "0", do_stats(r))
check("token account: commit in git", git(f"{REPOS}/dave/store.git", "cat-file", "blob", "main:https.txt") == "over https")
big6 = os.urandom(6 * 1024 * 1024 + 7)
dave.put_object(Bucket="store", Key="big6.bin", Body=big6)
check("token account: large streamed push", subprocess.run(["git", "-C", f"{REPOS}/dave/store.git", "cat-file", "blob", "main:big6.bin"], capture_output=True).stdout == big6)
r = dave.get_object(Bucket="store", Key="big6.bin")
check("token account: large GET", r["Body"].read() == big6 and source(r) in ("raw", "cache"), source(r))
r = dave.list_objects_v2(Bucket="store")
check("token account: list", [o["Key"] for o in r["Contents"]] == ["big6.bin", "https.txt"] and do_stats(r)["connects"] == "0")
dave_repo = f"{REPOS}/dave/store.git"
check("large PUT: blob uploaded with the REST API", gh_stats().get("api POST blobs dave", 0) == 1 and do_stats(r)["api-blobs"] == "1", do_stats(r))
before = gh_stats().get("api POST blobs dave", 0)
dave.put_object(Bucket="store", Key="small.txt", Body=b"small")
check("small PUT: no REST API", gh_stats().get("api POST blobs dave", 0) == before)
part = os.urandom(1024 * 1024)
mp = dave.create_multipart_upload(Bucket="store", Key="mp.bin")
parts = [dave.upload_part(Bucket="store", Key="mp.bin", UploadId=mp["UploadId"], PartNumber=n, Body=part) for n in (1, 2)]
done = dave.complete_multipart_upload(Bucket="store", Key="mp.bin", UploadId=mp["UploadId"],
                                      MultipartUpload={"Parts": [{"PartNumber": n, "ETag": p["ETag"]} for n, p in zip((1, 2), parts)]})
check("multipart via the REST API", gh_stats().get("api POST blobs dave", 0) == before + 1 and done["ETag"] == etag_of(part * 2)
      and subprocess.run(["git", "-C", dave_repo, "cat-file", "blob", "main:mp.bin"], capture_output=True).stdout == part * 2)
# Files pushed with git directly: their sizes are unknown to the service.
with __import__("tempfile").TemporaryDirectory() as tmp:
    run = lambda *a: subprocess.run(["git", "-C", tmp, *a], check=True, capture_output=True)
    run("init", "-q"); run("fetch", "-q", dave_repo, "main"); run("checkout", "-q", "FETCH_HEAD")
    run("config", "user.email", "x@x"); run("config", "user.name", "x")
    os.makedirs(f"{tmp}/ext/sub", exist_ok=True); os.makedirs(f"{tmp}/one", exist_ok=True)
    for name, n in [("ext/a.txt", 11), ("ext/b.txt", 222), ("ext/c.bin", 3333), ("ext/sub/d.txt", 44), ("one/x.txt", 5)]:
        open(f"{tmp}/{name}", "wb").write(os.urandom(n))
    run("add", "-A"); run("commit", "-qm", "external"); run("push", "-q", dave_repo, "HEAD:main")
s0 = gh_stats()
r = dave.list_objects_v2(Bucket="store", Prefix="ext/", Delimiter="/")
check("list sizes from one REST tree listing", {o["Key"]: o["Size"] for o in r["Contents"]} == {"ext/a.txt": 11, "ext/b.txt": 222, "ext/c.bin": 3333}
      and gh_stats().get("api GET trees dave", 0) == s0.get("api GET trees dave", 0) + 1
      and gh_stats().get("raw HEAD dave", 0) == s0.get("raw HEAD dave", 0), r.get("Contents"))
r = dave.list_objects_v2(Bucket="store", Prefix="ext/")
check("recursive listing: sizes already known", {o["Key"]: o["Size"] for o in r["Contents"]}["ext/sub/d.txt"] == 44)
s0 = gh_stats()
h = dave.head_object(Bucket="store", Key="one/x.txt")
check("single HEAD: raw HEAD, not the tree API", h["ContentLength"] == 5 and gh_stats().get("raw HEAD dave", 0) == s0.get("raw HEAD dave", 0) + 1
      and gh_stats().get("api GET trees dave", 0) == s0.get("api GET trees dave", 0))
open(f"{REPOS}/api-down", "w").close()
big2 = os.urandom(2 * 1024 * 1024)
dave.put_object(Bucket="store", Key="big2.bin", Body=big2)
os.remove(f"{REPOS}/api-down")
check("REST API refused: blob hashed and pushed here instead",
      subprocess.run(["git", "-C", dave_repo, "cat-file", "blob", "main:big2.bin"], capture_output=True).stdout == big2)

# --- CPU micro-benchmarks (BENCH_ENDPOINT=1) ------------------------------------------------
b = json.load(urllib.request.urlopen(f"{EP}/__bench?mb=8&reps=3"))
check("bench endpoint", {"sha1", "base64", "pack_stored", "tree_json"} <= set(b["results"]) and "put_via_git" in b["estimates"])
print("     bench (local workerd, ms per MB):", {k: v["ms_per_mb"] for k, v in b["results"].items()})
print("     estimates:", b["estimates"])

# --- public buckets (anonymous reads) ------------------------------------------------------
anon = lambda path, method="GET": urllib.request.urlopen(urllib.request.Request(f"{EP}/{path}", method=method))
def anon_status(path, method="GET"):
    try:
        return anon(path, method).status
    except urllib.error.HTTPError as e:
        return e.code
r = anon("pub/docs/readme.txt")
check("anonymous GET of a public bucket", r.read() == b"hello\n" and r.headers["ETag"] == etag_of(b"hello\n"))
check("anonymous HEAD", anon("pub/docs/readme.txt", "HEAD").headers["Content-Length"] == "6")
seed = git(data_repo, "rev-list", "--max-parents=0", "main")
check("anonymous GET of a version", anon(f"pub/run.sh?versionId={seed}").read() == b"#!/bin/sh\necho hi\n")
check("anonymous list needs list: true", anon_status("pub?list-type=2") == 403)
check("anonymous list (pubx)", b"<Key>hello.txt</Key>" in anon("pubx?list-type=2").read())
check("public bucket on a custom ref", anon("pubx/hello.txt").read() == b"in a custom ref")
check("anonymous PUT denied", anon_status("pub/x.txt", "PUT") == 403)
check("anonymous subresource denied", anon_status("pub/docs/readme.txt?acl") == 403)
check("non-public bucket denied", anon_status("data/docs/readme.txt") == 403)
check("anonymous missing key", anon_status("pub/nope.txt") == 404)
check("private repository through a public bucket", anon("bobpub/x.txt").read() == b"rsa")
unsigned = boto3.client("s3", endpoint_url=EP, region_name="us-east-1",
                        config=Config(signature_version=botocore.UNSIGNED, s3={"addressing_style": "path"}))
check("boto3 unsigned client", unsigned.get_object(Bucket="pub", Key="docs/readme.txt")["Body"].read() == b"hello\n")

# --- repository integrity --------------------------------------------------------------
for repo in [data_repo, f"{REPOS}/bob/store.git", f"{REPOS}/carol/store.git", f"{REPOS}/dave/store.git"]:
    r = subprocess.run(["git", "-C", repo, "fsck", "--strict", "--no-dangling"], capture_output=True, text=True)
    check(f"git fsck --strict {repo.split('/repos/')[1]}", r.returncode == 0, r.stdout + r.stderr)

print(f"\nall {passed} checks passed")
