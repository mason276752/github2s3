# github2s3

English | [繁體中文](README.zh-TW.md)

Turn a GitHub repository into S3-compatible object storage. It runs on Cloudflare Workers and is written in Rust, compiled to wasm.
The Worker talks to GitHub's `git-upload-pack` / `git-receive-pack` directly: over **HTTPS** (git smart HTTP) when it can,
otherwise over **SSH** (Workers TCP sockets); object bodies come from `raw.githubusercontent.com` first.
**Every write is a commit**, and only the objects a request actually needs are fetched: history is never downloaded.

| S3 parameter | Maps to |
| --- | --- |
| Access Key ID | GitHub user / organization (the repo owner) |
| Secret Access Key | The account's Secret Access Key, or an SSH private key it uses (the account key, or a bucket's deploy key) |
| Bucket | Repository name |
| Region | A branch or any ref (created automatically on the first write if it does not exist) |

```
S3 clients ──▶ Front Worker (every edge location)
                 │  ├ routes by access key + bucket (unsigned GET/HEAD: by the public buckets)
                 │  └ GetObject bodies come from: the edge cache → raw.githubusercontent.com (addressed by
                 │    commit) → the Durable Object; the first two never pass through wasm
                 ▼
               Durable Object (one per repo, placed near GitHub in enam)
                 ├ SigV4 verification, S3 ↔ git tree mapping
                 ├ git smart HTTP (TLS done by the runtime), or an SSH connection pool (persistent protocol v2 upload-pack channels)
                 ├ commit / tree / blob size caches (all keyed by oid)
                 ├ one write queue per ref: concurrent writes are merged into one commit
                 └ multipart parts staged in SQLite storage
                 ▼ HTTPS, or SSH :22 (curve25519, chacha20-poly1305 / AES-GCM, host key pinned to GitHub's published fingerprints)
               github.com
```

## Access control

* The **front Worker verifies signatures first** (a few HMACs): unknown keys, bad signatures and expired requests are
  rejected at the edge, without creating a Durable Object or parsing a private key. The Durable Object checks the
  signature again, along with the body.
* By default, every `<account>/<repo>` the account's key (or token) can reach on GitHub is a bucket, and an account's
  buckets are only what ListBuckets shows. With `RESTRICT_BUCKETS=1`, they become an allowlist and other repos answer
  `403 AccessDenied`.
* A bucket's deploy key only signs requests for that bucket (and ListBuckets): it never opens the account's other buckets.
* The fundamental limit is on GitHub's side: a deploy key bound to one repo, or a fine-grained PAT with only the repos needed.
* Anonymous requests can only read the public buckets set in the [admin panel](#admin-panel) (independent of `RESTRICT_BUCKETS`).

## One design point you need to know

AWS SigV4 **never sends the Secret Access Key over the network**; the client only sends an HMAC signature computed from it.
So the Worker must already hold each account's private keys, both to (1) verify signatures and (2) SSH into GitHub with them.
The keys are entered in the [admin panel](#admin-panel) and kept in its Durable Object storage; clients use **the same
private key** as their Secret Access Key: the account key for any of its buckets, a bucket's deploy key for that bucket
only. An account can also have a separate Secret Access Key (required for a token-only account).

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
| GET pulls the blob from GitHub every time | Edge Cache API (by blob oid) → `raw.githubusercontent.com` (addressed by commit SHA, streamed to the client without entering wasm) → git only as a fallback |
| HEAD / List need size and MD5 | The ETag is the blob's git oid (which git computes anyway), so only the size is needed: recorded at write time, kept in memory and (optionally) KV; a few unknown ones are read with raw HEAD requests |
| Multipart: parts pushed to git, pulled back and pushed again on completion (3× traffic) | Parts are staged in the Durable Object's SQLite; data goes to GitHub **once** |
| Every blob is deflated on push (the most expensive step in wasm) | Sent as zlib stored blocks by default (a copy plus a checksum); GitHub repacks on its side. `PACK_COMPRESSION=auto` compresses again |
| SSH key exchange, signatures and per-byte encryption run in wasm | HTTPS whenever possible (anonymous reads of public repos; reads and writes with an account token); TLS is done by the runtime |
| The received pack's SHA-1 checksum is recomputed | Skipped: the transport (SSH MAC / TLS) already guarantees integrity |
| Large writes hash the content twice (blob id and pack checksum) | With a token, blobs ≥ `API_BLOB_MIN_BYTES` (1 MiB by default) are uploaded with the REST API (`POST /git/blobs`) and GitHub computes the id; the push then carries only trees and the commit. Only base64 is left in wasm |
| Listing files written by others looks up sizes one by one | With a token, one REST tree listing (`GET /git/trees`) brings the sizes of a whole directory |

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

With `DEBUG_HEADERS=1`, responses carry `x-github2s3-stats` (SSH connections, ls-refs, fetches, pushes, commits, HTTP
requests, raw HEADs), and GetObject also carries `x-github2s3-source` (`cache` / `raw` / `repo`);
`tests/e2e/efficiency.py` uses them to verify the table above.

### Transports

| Operation | Default (`GIT_TRANSPORT=auto`) |
| --- | --- |
| Reads (ls-refs, trees, blobs) | HTTPS: anonymous for public repos, with the account's token for private ones; if refused (private, no token), SSH for the next 5 minutes |
| Writes (push) | HTTPS (the pack is streamed) when the account has a token, otherwise SSH |
| GetObject bodies | `raw.githubusercontent.com/<owner>/<repo>/<commit>/<key>` (with the token for private repos); on failure the Durable Object reads the blob with git |

| Large blob uploads, directory size listings | GitHub REST API when the account has a token; on failure (rate limits included) git, with the API off for a minute |

With a token, an account never needs SSH, so there is no SSH handshake at all. `GIT_TRANSPORT=ssh` restores SSH-only operation.
GitHub applies secondary rate limits to content-creating REST requests (generally 80 per minute and 500 per hour), so
only large files go through the API.

### Measuring CPU

With `BENCH_ENDPOINT=1`, `GET /__bench?mb=8` times the per-byte operations in the running runtime (SHA-1, base64, the
push pack, deflate, inflate, REST tree JSON parsing, ...) in ms per MB, and estimates how large a PUT fits in
`budget_ms` (10 by default), through git and through the REST API. The Workers clock only moves on I/O, so each
measurement ends with a timer (1 ms resolution); with `?op=sha1` the request does a single operation, and its CPU time
in Workers Observability is exact. Enable it for debugging only (it burns CPU on purpose), and tune
`API_BLOB_MIN_BYTES` from the results.

## Deployment

Deploy the Worker first, then add the accounts in the [admin panel](#admin-panel). For SSH, prepare keys **without a
passphrase** that can write to the repositories:

* Per repository: Repo → Settings → Deploy keys → check **Allow write access**. A GitHub deploy key can only be attached
  to one repo, so in the panel each bucket can have its own deploy key. The panel can also **generate** it: the Worker
  makes an Ed25519 key, keeps the private half, and shows the public key to copy into GitHub.
* Several repos with one key: add it to the SSH keys of a (bot) account, and set it as the account's SSH key in the panel.

An account can also have a **GitHub personal access token**: git then runs over HTTPS, and files of private repos can be
downloaded from `raw.githubusercontent.com`. A **fine-grained PAT** is recommended: select only the repos it needs and
grant **Contents: Read and write** (this covers git over HTTPS, raw downloads and the REST blob and tree calls). A classic
PAT works too (scope `repo`, or `public_repo` for public repos only) but reaches every repo of the account. GitHub App
installation tokens expire after an hour and are not refreshed here, so they cannot be used. When a PAT expires, replace
it in the admin panel (until then HTTPS and REST API calls fail and fall back to SSH).
A token-only account needs no SSH key; its Secret Access Key is then the configured `secret`.

> **Workers Paid** is recommended: SHA-1 (and, over SSH, encryption) still run in wasm, and MB-sized writes or multipart
> completions exceed the Free plan's 10 ms of CPU. With a token (HTTPS), raw downloads and uncompressed blobs, small
> objects and cache hits fit much better on the Free plan.
> Over SSH, **Ed25519** keys are recommended (RSA signing is much slower in wasm).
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
$EDITOR deploy/terraform/terraform.tfvars      # account_id, admin_setup_token, custom_domain …

# 3. Deploy (builds the wasm, then runs terraform apply)
make tf-init
make deploy
terraform -chdir=deploy/terraform output endpoint
```

* Accounts and public buckets are not part of Terraform: add them in the admin panel after the first deploy, so no
  private key or token ends up in the Terraform state.
* `admin_setup_token` becomes the `ADMIN_SETUP_TOKEN` secret (see [First use](#admin-panel)). Without it, an
  `ADMIN_SETUP_TOKEN` set with `npx wrangler secret put` is kept across applies (`keep_bindings = ["secret_text"]`).
* Upgrading from a version that used `SSH_KEYS`: it is no longer read, but Terraform leaves the secret on the Worker,
  private keys included. Delete it with `npx wrangler secret delete SSH_KEYS --name github2s3`.
* Other settings go in `settings` (see the Configuration table below), e.g. `HEAD_CACHE_MS`, `MAX_OBJECT_SIZE`.
* Requires the cloudflare provider **≥ 5.30.0**: it reads the Worker's current migration tag before each upload and does
  not resend Durable Object migrations that are already applied, so repeated `apply` runs are safe.
* The edge Cache API only works on custom domains, so setting `custom_domain` is recommended.
* **Version switch after a deploy**: a Durable Object that is still serving requests keeps running the old code until
  it goes idle and is evicted (several minutes in practice). With `DEBUG_HEADERS=1`, the `build=` field of
  `x-github2s3-stats` shows the running version (`make build` embeds the commit and build time).
* Provider 5.30 wrongly reports `Provider produced inconsistent result` (`etag`) on updates that change only the wasm;
  `main.tf` appends the wasm's SHA-256 as a comment to the main module to avoid it, so `apply` completes normally.
* `terraform.tfstate` contains the admin setup token and is listed in `.gitignore`; never commit it.

### Option 2: wrangler

```sh
npx wrangler secret put ADMIN_SETUP_TOKEN   # recommended: a long random string; keep it
npx wrangler deploy                          # creates the Durable Object and migration from wrangler.toml
```

Then add the accounts and public buckets in the [admin panel](#admin-panel). The KV cache can be bound as `BLOB_META`
in `wrangler.toml` (optional).

## Admin panel

A static page (`web/`) manages accounts (Access Key ID, PAT, Secret Access Key, an account SSH key, and buckets, each
with an optional deploy key), public buckets and settings without redeploying. Accounts and public buckets exist only
here. `.github/workflows/pages.yml` publishes it to GitHub Pages; it talks to the
Worker's `/__admin/*` API.

```
Browser (GitHub Pages, web/) ──HTTPS + bearer token──▶ Front Worker /__admin/*
                                                          ▼
                                     Durable Object "__github2s3_admin" (SQLite)
                                     administrator, sessions, stored configuration
                                                          │ cached for ADMIN_CONFIG_TTL_SECS
                                                          ▼
           Front Worker and repository objects: accounts, public buckets, settings (over the environment)
```

**Publishing the page**

1. Settings → Pages → Source: **GitHub Actions**.
2. Optional: Settings → Secrets and variables → Actions → **Variables**: `GITHUB2S3_ENDPOINT` = the Worker's URL
   (pre-filled on the connect screen).
3. Push a change under `web/` to `main`, or run the workflow by hand. The page is at `https://<user>.github.io/<repo>/`.

The page has no build step and no dependencies, so it can be served from anywhere (`python3 -m http.server -d web`);
`?endpoint=https://s3.example.com` pre-fills the endpoint.

**First use**

* Open the page and enter the Worker's URL. A Worker without an administrator shows **First-time setup**: choose a
  username and a password (at least 8 characters), then sign in with them from then on.
* **Whoever completes the setup first becomes the administrator.** Set the `ADMIN_SETUP_TOKEN` secret before deploying
  (`npx wrangler secret put ADMIN_SETUP_TOKEN`, or `admin_setup_token` in Terraform) so the setup needs it. The same
  token resets forgotten credentials ("Forgot the password?" on the sign-in screen); the configuration is kept.
* `ADMIN_ORIGINS` limits the origins that may call the API (e.g. `https://you.github.io`).

**How it works**

* Accounts and public buckets come only from the panel (`SSH_KEYS` and `PUBLIC_BUCKETS` are no longer read). Panel
  settings replace environment variables of the same name; `ADMIN*` stay in the environment, so the panel cannot lock
  itself out.
* **Deploy keys**: each bucket can have its own private key, since GitHub binds a deploy key to one repository. For a
  repository, the Worker uses its bucket's deploy key, else the account's SSH key (with a PAT, git runs over HTTPS
  anyway). S3 clients sign with the account's Secret Access Key or SSH key for every bucket, or with a deploy key for
  its own bucket only. An account needs something clients can sign with, and a way into GitHub for every bucket.
  CopyObject across repositories over SSH needs a key that reaches both (the account key), or a PAT.
* **Generated keys**: "Generate a key" (for a bucket's deploy key or the account key) makes an Ed25519 key in the Worker
  when you save. The private key is stored and never handed out; the panel then lists the public keys with a link to
  the repository's "Add deploy key" page (check **Allow write access**), and the edit dialog keeps showing them.
  Since nobody else holds a generated key, clients cannot sign with it: such an account needs a Secret Access Key
  (or a key you uploaded).
* Each save is validated (private keys parsed, the whole configuration built) and bumps a version; a save based on an
  older version gets `409` and the page reloads. Changes apply within `ADMIN_CONFIG_TTL_SECS` (10 s): front Worker
  isolates reload in the background and pass the version they use to repository objects, which reload too and build
  new connections with the new credentials.
* Secrets are write-only: the API never returns a private key, PAT or secret, only the key type, its fingerprint and its
  **public key** (to add as a deploy key), and the PAT's first and last four characters.
* The password is stored as PBKDF2-HMAC-SHA256 (10,000 rounds, which fits the Workers CPU limit). Sessions are random
  256-bit bearer tokens, stored hashed, valid for 12 hours. After 5 failed attempts the panel locks for 30 s, doubling
  up to 15 minutes. Changing the password signs out every other session.
* The state lives in the storage of one more object of the existing `RepoObject` class (`__github2s3_admin`), so no
  new binding or migration is needed. It holds private keys and tokens: anyone with access to the Cloudflare account
  can read them.
* Unsigned requests under `/__admin/` go to the panel; signed S3 requests to a repository named `__admin` still work.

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

## Public buckets (anonymous reads)

Public buckets, set in the admin panel, can be read **without a signature**; each name maps to an `owner/repo`, a ref
and whether listing is allowed (like an AWS public-read bucket):

| Name | owner/repo | Ref | Allow listing |
| --- | --- | --- | --- |
| `photos` | `alice/photos` | (default branch) | no |
| `assets` | `alice/site` | `refs/data/assets` | no |
| `docs` | `alice/docs` | `gh-pages` | yes |

```sh
curl https://s3.example.com/photos/2024/a.jpg                       # path-style
curl https://photos.s3.example.com/2024/a.jpg                       # with S3_VHOST_DOMAIN=s3.example.com
curl "https://s3.example.com/photos/2024/a.jpg?versionId=<commit>"  # a historical version
aws s3 cp --no-sign-request --endpoint-url https://s3.example.com s3://photos/2024/a.jpg .
```

* Only GetObject, HeadObject and HeadBucket are allowed; ListObjects needs "Allow listing". Writes and subresources
  (`?acl`, ...) are always `403`.
* The ref is a branch name or a full `refs/...`; without one, the repo's default branch.
* A private repo can be a public bucket too: the Worker reads it with the account's token, or the bucket's deploy key / the account's SSH key. Without a configured
  account, only repos that are public on GitHub can be read.
* Signed requests are routed by access key as always; unlisted buckets answer anonymous requests with `403`.
* Responses go through the edge cache and raw downloads as well, and `CORS_ALLOW_ORIGIN` applies (browsers can load them directly).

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
* **ETag** is the blob's git oid (40 hex digits, what `git rev-parse main:path` prints), not an MD5: it costs nothing
  to compute, and CompleteMultipartUpload returns the same ETag as later HEAD requests. Clients that check "ETag == MD5"
  need care (S3 itself does not guarantee MD5 ETags for multipart or SSE-KMS objects). Multipart part ETags are random tags.
* A git tree cannot hold both `a` and `a/b`, empty path segments (`a//b`), `.`, `..` or `.git`; empty "folder objects" ending in `/` are no-ops.
* Objects not written through this service need their size looked up on the first List / HEAD: with raw HEAD requests
  when there are few (≤ `RAW_HEAD_MAX`), otherwise by downloading the blobs (cached afterwards).
* Incomplete multipart uploads do not expire automatically (abort them).
* `UploadPartCopy`, object lock, lifecycle and similar features are not implemented (`501 NotImplemented`).

## Configuration

Accounts and public buckets are set in the [admin panel](#admin-panel). The settings below are environment variables
(`wrangler.toml` / Terraform `settings`); the panel can override all of them except `ADMIN*`.

| Variable | Default | Description |
| --- | --- | --- |
| `GIT_TRANSPORT` | `auto` | `auto`: HTTPS whenever possible (see Transports); `ssh`: SSH only; `https`: HTTPS only |
| `GIT_HTTP_BASE` | `https://github.com` (when `SSH_HOST` is GitHub) | Smart HTTP base URL; `off` disables |
| `RAW_BASE_URL` | `https://raw.githubusercontent.com` (likewise) | Where file contents are read; `off` disables |
| `HTTP_REPO_TEMPLATE` | `REPO_PATH_TEMPLATE` without `.git` | `owner/repo` in HTTPS and raw URLs |
| `RAW_HEAD_MAX` | `20` | At most this many sizes per request are read with raw HEAD requests; more come from git |
| `PACK_COMPRESSION` | `none` | `none`: blobs are not deflated on push (saves CPU); `auto`: deflate, except already-compressed formats |
| `RESTRICT_BUCKETS` | — | When `1`, each account may only use the buckets listed for it in the admin panel (reads, writes and CopyObject sources); otherwise every repo its key can reach is a bucket |
| `GITHUB_API_BASE` | `https://api.github.com` (when `SSH_HOST` is GitHub) | REST API base (needs the account's token); `off` disables |
| `API_BLOB_MIN_BYTES` | `1048576` | Blobs at least this large are uploaded with the REST API; `off` disables |
| `BENCH_ENDPOINT` | — | When `1`, serves `GET /__bench` (see Measuring CPU) |
| `SSH_HOST` / `SSH_PORT` / `SSH_USER` | `github.com` / `22` / `git` | Use `ssh.github.com` / `443` if port 22 is blocked |
| `SSH_HOST_FINGERPRINTS` | GitHub's three published SHA256 fingerprints | Comma-separated; `*` disables verification (insecure) |
| `SSH_POOL_SIZE` | `4` | Maximum SSH connections per repo |
| `SSH_IDLE_SECS` | `50` | Connections idle longer than this are re-established |
| `SSH_KEEPALIVE_SECS` | `0` | When > 0, a Durable Object alarm pings idle SSH connections this often (only while the repo had a request in the last 10 minutes), so the next request needs no new handshake; keep it below `SSH_IDLE_SECS`. Keeps the Durable Object awake |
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
| `BLOB_META` (KV binding) | — | Persistent cache of blob sizes |
| `ADMIN_SETUP_TOKEN` (secret) | — | Required by the admin panel's first-time setup; its holder can reset the admin credentials |
| `ADMIN_ORIGINS` | `*` | Origins allowed to call the admin API (comma-separated) |
| `ADMIN_CONFIG_TTL_SECS` | `10` | How long Workers reuse the admin panel's configuration before reloading it |

## Development and testing

```sh
cargo test                          # unit tests (including AWS's official SigV4 test vectors)
tests/e2e/run.sh                    # local sshd + a fake GitHub HTTPS side + bare repos + wrangler dev (with the Durable Object) + boto3
E2E_AWSCLI=1 tests/e2e/run.sh       # also exercise the AWS CLI (sync / cp / rm)
cargo run --example probe -- github.com 22 ~/.ssh/id_ed25519 owner/repo.git   # native SSH + ls-refs probe
```

The end-to-end test creates a private `sshd` (127.0.0.1:2222), test keys and bare repos in a temporary directory, plus
`fake_github.py` (127.0.0.1:8788), a stand-in for github.com's HTTPS side: smart HTTP through `git http-backend`, and raw
files with HEAD and Range (bob's repos are private, dave only has a token). It runs the front Worker and the Durable
Object in the real workerd runtime, configures the accounts through the admin API (`configure.py`), and covers
functionality (96 checks, including transports, the REST API and public buckets, ending with `git fsck --strict` on
every repo), concurrency, large objects, the efficiency metrics of `efficiency.py`, and the admin API with per-bucket
deploy keys (`test_admin.py`).

## Code layout

```
src/ssh/            SSH client: KEX, AEAD ciphers, public key auth, multiplexed channels, pipelined exec
src/git/            pkt-line, protocol v2 fetch/ls-refs, receive-pack push, smart HTTP, streaming packfile read/write, tree editing and listing
src/service.rs      Per-repo service: transport choice (HTTPS / SSH), connection pool, raw URLs, head tracking, oid caches, write coalescing (group commit)
src/github.rs       GitHub REST API: blob uploads (streamed base64), tree listings with sizes
src/bench.rs        CPU micro-benchmarks behind GET /__bench
src/admin.rs        Admin panel API: administrator, sessions, accounts (deploy keys), public buckets, setting overrides
src/s3/             SigV4, XML, routing and the S3 operations
src/worker_entry.rs Front Worker (routing, public buckets, edge cache, raw downloads) and Durable Object (SQLite multipart staging, keepalive alarm)
deploy/terraform/   Terraform deployment (Worker, Durable Object, KV, domains)
web/                Admin panel: a static page (no build step), published by .github/workflows/pages.yml
```
