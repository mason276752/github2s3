# github2s3

English | [繁體中文](README.zh-TW.md)

Turn a GitHub repository into S3-compatible object storage. It runs on Cloudflare Workers and is written in Rust, compiled to wasm.
The Worker talks to GitHub's `git-upload-pack` / `git-receive-pack` directly over **SSH** (Workers TCP sockets).
**Every write is a commit**, and only the objects a request actually needs are fetched: history is never downloaded.

| S3 parameter | Maps to |
| --- | --- |
| Access Key ID | GitHub user / organization (the repo owner) |
| Secret Access Key | That account's SSH private key |
| Bucket | Repository name |
| Region | A branch or any ref (created automatically on the first write if it does not exist) |

```
S3 clients ──▶ Front Worker (every edge location)
                 │  ├ routes by access key + bucket
                 │  └ serves GetObject bodies from the edge cache (blobs are addressed by oid, never stale)
                 ▼
               Durable Object (one per repo, placed near GitHub in enam)
                 ├ SigV4 verification, S3 ↔ git tree mapping
                 ├ SSH connection pool (persistent protocol v2 upload-pack channels)
                 ├ commit / tree / blob metadata caches (all keyed by oid)
                 ├ one write queue per ref: concurrent writes are merged into one commit
                 └ multipart parts staged in SQLite storage
                 ▼ SSH :22 (curve25519, chacha20-poly1305 / AES-GCM, host key pinned to GitHub's published fingerprints)
               github.com
```

## One design point you need to know

AWS SigV4 **never sends the Secret Access Key over the network**; the client only sends an HMAC signature computed from it.
So the Worker must already hold each account's private key, both to (1) verify signatures and (2) SSH into GitHub with it.
The keys are stored in the encrypted Worker secret `SSH_KEYS`; clients use **the same private key** as their Secret Access Key.

Any of these spellings is accepted as the Secret Access Key (they all refer to the same key):

* The full PEM text (with or without a trailing newline)
* The **single-line form**: the PEM's base64 body without the header/footer lines and line breaks (easiest to put in `~/.aws/credentials`)
* The PEM pasted into a GUI client's single-line field (line breaks removed or turned into spaces)

```sh
# Produce the single-line form
sed '1d;$d' ~/.ssh/id_ed25519 | tr -d '\n'
```

## Performance: do only what the client asked for

| What each request used to cost | Now |
| --- | --- |
| TCP + SSH handshake + public key auth (about 5 RTT) | Reused from the Durable Object's connection pool: **0** |
| Open a channel and exec `git-upload-pack` | Persistent channel; `ls-refs` runs on a pre-opened channel with exec and the request sent together (pipelined) |
| Fetch every tree of the branch on a read | Only the trees along the key's path (`want <tree>` + `filter tree:0` = exactly 1 object), cached by oid |
| Read the ref and trees before writing | No read: push directly from the head and trees in memory; the `receive-pack` ref advertisement is a free, authoritative state check and triggers a retry if stale |
| N concurrent writes = N pushes + CAS conflict retries | Writes to the same ref are queued and merged: **N writes → 1 commit, 1 push** |
| GET pulls the blob from GitHub every time | Edge Cache API (by blob oid) → Durable Object memory → GitHub only on a miss |
| HEAD / List need size and MD5 | Recorded at write time; kept by oid in memory and (optionally) KV |
| Multipart: parts pushed to git, pulled back and pushed again on completion (3× traffic) | Parts are staged in the Durable Object's SQLite; data goes to GitHub **once** |
| Already-compressed content (jpg/png/zip/mp4…) is deflated anyway | Detected by magic bytes / entropy and stored as-is, saving wasm CPU |

### Git techniques

* **Never fetch history**: commits are always fetched with `deepen 1`; trees with `filter blob:none` or `filter tree:0`.
* **Explicitly requested objects are never filtered out**: `want <tree-oid>` + `filter tree:0` returns exactly that tree,
  so reading `a/b/c.txt` needs only three trees: root, `a` and `a/b`.
* **Incremental updates after an external push**: first fetch only the commit (`deepen 1` + `filter tree:0`); if every parent's
  trees are cached, fetch with `have <parents>` + `filter blob:none` (without `deepen`) to get **exactly the changed trees**.
  (Measured: git ignores `have` when `deepen` is present, and `deepen-since` aborts upload-pack when timestamps tie or go
  backwards, hence this two-step approach.)
* **`ls-refs` always runs in a fresh git process**: a long-lived `git-upload-pack` caches loose refs and reports a stale
  head after our own push. Objects are immutable, so `fetch` still uses the persistent channel.
* **Compare-and-swap pushes**: each push carries the old commit id and `receive-pack` atomically rejects stale updates.
  If the connection drops after sending, the ref is re-read to check whether the commit landed, so writes are never duplicated.
* **Identical content makes no commit**: nothing is pushed when the tree did not change, and blobs the server already has are not resent.

With `DEBUG_HEADERS=1`, responses carry `x-github2s3-stats` (connections, ls-refs, fetches, pushes, commits);
`tests/e2e/efficiency.py` uses it to verify the table above.

## Deployment

First prepare an SSH key **without a passphrase** that can write to the target repositories:

* One repo: Repo → Settings → Deploy keys → check **Allow write access** (a GitHub deploy key can only be attached to one repo)
* Several repos: add it to the SSH keys of a (bot) account

> **Workers Paid** is recommended: SSH, SHA-1/MD5 and zlib all run in wasm. **Ed25519** keys are recommended (RSA signing is much slower in wasm).
> Use one deployment method only; mixing them makes each overwrite the other's configuration.

### Option 1: Terraform (`deploy/terraform`)

Creates the Worker (two modules: JS + wasm), the Durable Object (SQLite, with its migration),
the `BLOB_META` KV namespace, the `workers.dev` subdomain and an optional custom domain.

```sh
# 1. API token: Account › Workers Scripts: Edit, Account › Workers KV Storage: Edit;
#    a custom domain also needs Workers Routes permission on that zone
export CLOUDFLARE_API_TOKEN=...

# 2. Configure
cp deploy/terraform/terraform.tfvars.example deploy/terraform/terraform.tfvars
$EDITOR deploy/terraform/terraform.tfvars      # account_id, ssh_key_files, custom_domain …

# 3. Deploy (builds the wasm, then runs terraform apply)
make tf-init
make deploy
terraform -chdir=deploy/terraform output endpoint
```

* `ssh_key_files = { "<GitHub account>" = "~/.ssh/xxx" }` reads the private keys at plan time and stores them as the
  `SSH_KEYS` secret; CI can pass the complete JSON through `TF_VAR_ssh_keys_json` instead. **The private keys end up in
  the Terraform state**, so use a remote backend with encryption (see `versions.tf`).
* If neither is set, Terraform does not manage `SSH_KEYS` (`keep_bindings = ["secret_text"]`); set it with
  `npx wrangler secret put SSH_KEYS --name github2s3` and later applies keep it.
* `buckets = { "<GitHub account>" = ["repo-a", "repo-b"] }`: repositories returned by ListBuckets (SSH cannot list
  repositories, and GUI clients usually start from the bucket list).
* Other settings go in `settings` (see the Configuration table below), e.g. `HEAD_CACHE_MS`, `MAX_OBJECT_SIZE`.
* Requires the cloudflare provider **≥ 5.30.0**: it reads the Worker's current migration tag before each upload and does
  not resend Durable Object migrations that are already applied, so repeated `apply` runs are safe.
* The edge Cache API only works on custom domains, so setting `custom_domain` is recommended.
* **Version switch after a deploy**: a Durable Object that is still serving requests keeps running the old code until
  it goes idle and is evicted (several minutes in practice). With `DEBUG_HEADERS=1`, the `build=` field of
  `x-github2s3-stats` shows the running version (`make build` embeds the commit and build time).
* Provider 5.30 wrongly reports `Provider produced inconsistent result` (`etag`) on updates that change only the wasm;
  `main.tf` appends the wasm's SHA-256 as a comment to the main module to avoid it, so `apply` completes normally.
* `terraform.tfstate` contains the private keys and is listed in `.gitignore`; never commit it.

### Option 2: wrangler

```sh
jq -n --rawfile k ~/.ssh/github2s3_ed25519 '{"my-github-user": $k}' | npx wrangler secret put SSH_KEYS
npx wrangler deploy        # creates the Durable Object and migration from wrangler.toml
```

A `SSH_KEYS` value can also be an object: `{"key": "<private key>", "buckets": ["repo-a","repo-b"], "secret": "<an extra, shorter accepted secret>"}`.
`buckets` is returned by ListBuckets (SSH cannot list repositories). The KV cache can be bound as `BLOB_META` in `wrangler.toml` (optional).

## Region → ref rules

| Region | ref |
| --- | --- |
| `auto`, `us-east-1`, empty | The repo's default branch (whatever HEAD points to) |
| `main` | `refs/heads/main` |
| `feature/login` | `refs/heads/feature/login` |
| `refs/heads/master`, `refs/data/xxx` | Used as-is |
| `refs--data--xxx`, `feature--login` | `--` stands for `/` (for clients that only accept DNS-style regions, e.g. boto3, the AWS CLI, the AWS SDK for JS) |

Ref names are validated with the `git check-ref-format` rules. A ref that does not exist reads as an empty bucket and is
created with a root commit on the first write.

## Client examples

```sh
# AWS CLI
export AWS_ACCESS_KEY_ID=my-github-user
export AWS_SECRET_ACCESS_KEY="$(sed '1d;$d' ~/.ssh/github2s3_ed25519 | tr -d '\n')"
export AWS_DEFAULT_REGION=refs--data--backup        # → refs/data/backup
aws --endpoint-url https://s3.example.com s3 sync ./photos s3://my-repo/photos/
```

```python
# boto3
s3 = boto3.client("s3", endpoint_url="https://s3.example.com",
                  aws_access_key_id="my-github-user",
                  aws_secret_access_key=open(os.path.expanduser("~/.ssh/github2s3_ed25519")).read(),
                  region_name="main",
                  config=botocore.config.Config(s3={"addressing_style": "path"}))
```

```ini
# rclone (~/.config/rclone/rclone.conf)
[gh]
type = s3
provider = Other
endpoint = https://s3.example.com
access_key_id = my-github-user
secret_access_key = <single-line form of the private key>
region = refs--data--backup
force_path_style = true
```

Path-style addressing (`/bucket/key`) is the default. For virtual-hosted style, set `S3_VHOST_DOMAIN` and route `*.<domain>` to the Worker.

## Supported operations

| Category | Operations |
| --- | --- |
| Objects | GetObject (Range, conditional requests, `response-*` overrides, `versionId` = commit SHA), HeadObject, PutObject (`If-None-Match: *`), CopyObject (no data re-sent within a repo; also across repos and from a `versionId`), DeleteObject, DeleteObjects (one commit) |
| Listing | ListObjects v1 / v2 (prefix, any delimiter, pagination, `encoding-type=url`, `start-after`) |
| Multipart | Create / UploadPart / Complete / Abort / ListParts / ListMultipartUploads |
| Buckets | HeadBucket, CreateBucket (creates the ref with an empty commit if missing), DeleteBucket (deletes the ref only when its tree is empty), GetBucketLocation, GetBucketVersioning, ListBuckets |
| Auth | SigV4 header, presigned URLs, `aws-chunked` (chunk signatures and trailer checksums), `Content-MD5` |

* Each write (or batch of merged writes) is one commit, with messages like `PutObject photos/a.jpg`; merged batches list
  every entry. If one entry in a batch fails (e.g. its `If-None-Match` precondition), only that entry is rejected.
* Overwriting an executable keeps mode `100755`; symlinks are served with their target path as content; submodules are not listed.
* `x-amz-version-id` returns the commit SHA, and `versionId=<sha>` reads a historical version.

## Consistency

* Writes through this service: read-after-write consistent; all requests for a repo go through the same Durable Object.
* Changes pushed with git directly: by default every read confirms the head with `ls-refs` (`HEAD_CACHE_MS=0`).
  Setting it to e.g. `1000` lets heavy read traffic share results for up to one second (requests arriving at the same
  time already share a single `ls-refs`).

## Limitations

* **Object size**: 50 MiB by default (`MAX_OBJECT_SIZE`). GitHub rejects files over 100 MiB, and Workers have 128 MB of memory.
* **Metadata is not stored**: `Content-Type` is inferred from the file extension; `x-amz-meta-*`, tagging and ACLs are not supported.
* **LastModified** is the time of the ref's latest commit, with one-second precision.
* **ETag** is the MD5 of the content; CompleteMultipartUpload returns an `md5-N` ETag, while later HEAD requests return the MD5 of the whole content.
* A git tree cannot hold both `a` and `a/b`, empty path segments (`a//b`), `.`, `..` or `.git`; empty "folder objects" ending in `/` are no-ops.
* Objects not written through this service need their blob downloaded on the first List / HEAD to learn their size and MD5 (cached afterwards).
* Incomplete multipart uploads do not expire automatically (abort them).
* `UploadPartCopy`, object lock, lifecycle and similar features are not implemented (`501 NotImplemented`).

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `SSH_KEYS` (secret) | — | `{"account": "private key"}` |
| `SSH_HOST` / `SSH_PORT` / `SSH_USER` | `github.com` / `22` / `git` | Use `ssh.github.com` / `443` if port 22 is blocked |
| `SSH_HOST_FINGERPRINTS` | GitHub's three published SHA256 fingerprints | Comma-separated; `*` disables verification (insecure) |
| `SSH_POOL_SIZE` | `4` | Maximum SSH connections per repo |
| `SSH_IDLE_SECS` | `50` | Connections idle longer than this are re-established |
| `DO_LOCATION_HINT` | `enam` | Durable Object placement hint (GitHub's SSH endpoints are in eastern North America) |
| `HEAD_CACHE_MS` | `0` | Maximum age of a ref head used for reads |
| `TREE_CACHE_MB` / `BLOB_CACHE_MB` | `32` / `16` | Per-repo memory cache limits |
| `REPO_PATH_TEMPLATE` | `{owner}/{repo}.git` | |
| `DEFAULT_BRANCH_REGIONS` | `auto,us-east-1` | Regions that map to the default branch |
| `MAX_OBJECT_SIZE` | `52428800` | Bytes |
| `MAX_FETCH_BYTES` | `max(2×MAX_OBJECT_SIZE, 96 MiB)` | Maximum decompressed size of a single fetch |
| `COMMIT_NAME` / `COMMIT_EMAIL` | `github2s3` / `github2s3@users.noreply.github.com` | |
| `S3_VHOST_DOMAIN` | — | Enables virtual-hosted style |
| `CORS_ALLOW_ORIGIN` | `*` | Allowed origins (comma-separated); `off` disables. Requests still need a valid signature; browser-based S3 clients need this |
| `DEBUG_HEADERS` | — | When `1`, responses include `x-github2s3-stats` |
| `BLOB_META` (KV binding) | — | Persistent cache of blob sizes / MD5s |

## Development and testing

```sh
cargo test                          # unit tests (including AWS's official SigV4 test vectors)
tests/e2e/run.sh                    # local sshd + bare repos + wrangler dev (with the Durable Object) + boto3
E2E_AWSCLI=1 tests/e2e/run.sh       # also exercise the AWS CLI (sync / cp / rm)
cargo run --example probe -- github.com 22 ~/.ssh/id_ed25519 owner/repo.git   # native SSH + ls-refs probe
```

The end-to-end test creates a private `sshd` (127.0.0.1:2222), test keys and bare repos in a temporary directory, runs
the front Worker and the Durable Object in the real workerd runtime, and covers functionality (52 checks), concurrency,
large objects and the efficiency metrics of `efficiency.py`, finishing with `git fsck --strict` on every repo.

## Code layout

```
src/ssh/            SSH client: KEX, AEAD ciphers, public key auth, multiplexed channels, pipelined exec
src/git/            pkt-line, protocol v2 fetch/ls-refs, receive-pack push, streaming packfile read/write, tree editing and listing
src/service.rs      Per-repo service: connection pool, head tracking, oid caches, write coalescing (group commit)
src/s3/             SigV4, XML, routing and the S3 operations
src/worker_entry.rs Front Worker (routing, edge cache) and Durable Object (SQLite multipart staging)
deploy/terraform/   Terraform deployment (Worker, Durable Object, KV, domains)
```
