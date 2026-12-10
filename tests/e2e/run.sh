#!/usr/bin/env bash
# End-to-end test: a private sshd serving local bare repositories, a fake
# github.com HTTPS side for the same repositories (smart HTTP + raw files,
# fake_github.py), the worker under `wrangler dev` (real workerd runtime),
# and boto3 / AWS CLI as clients.
#
#   tests/e2e/run.sh            # needs: git, sshd, ssh-keygen, python3, node/npx, cargo + worker-build
#   E2E_AWSCLI=1 tests/e2e/run.sh   # also exercise the AWS CLI (slow to install)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/tests/e2e"
WORK=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/github2s3-e2e.XXXXXX")}
SSH_PORT=${SSH_PORT:-2222}
HTTP_PORT=${HTTP_PORT:-8787}
GH_PORT=${GH_PORT:-8788}
export ENDPOINT="http://127.0.0.1:$HTTP_PORT"
echo "work dir: $WORK"

killtree() { local p=$1 c; for c in $(pgrep -P "$p" 2>/dev/null); do killtree "$c"; done; kill "$p" 2>/dev/null || true; }
cleanup() {
  [ -f "$WORK/sshd/sshd.pid" ] && kill "$(cat "$WORK/sshd/sshd.pid")" 2>/dev/null || true
  [ -n "${WRANGLER_PID:-}" ] && killtree "$WRANGLER_PID"
  [ -n "${GH_PID:-}" ] && kill "$GH_PID" 2>/dev/null || true
}
trap cleanup EXIT

mkdir -p "$WORK"/{keys,sshd,repos/alice,repos/bob,repos/carol,repos/dave}

# --- client keys: ed25519, ecdsa, rsa (OpenSSH) and rsa (legacy PEM) -------------
ssh-keygen -q -t ed25519 -N "" -C e2e -f "$WORK/keys/test_ed25519"
ssh-keygen -q -t ecdsa -N "" -C e2e -f "$WORK/keys/test_ecdsa"
ssh-keygen -q -t rsa -b 3072 -N "" -C e2e -f "$WORK/keys/test_rsa"
cp "$WORK/keys/test_rsa" "$WORK/keys/test_rsa_pem"
ssh-keygen -q -p -m PEM -N "" -P "" -f "$WORK/keys/test_rsa_pem" >/dev/null

# --- private sshd on 127.0.0.1:$SSH_PORT --------------------------------------
for t in ed25519 ecdsa rsa; do ssh-keygen -q -t $t -N "" -f "$WORK/sshd/host_$t"; done
cat "$WORK"/keys/test_{ed25519,ecdsa,rsa}.pub > "$WORK/sshd/authorized_keys"
GIT_EXEC=$(git --exec-path)
cat > "$WORK/sshd/sshd_config" <<EOF
Port $SSH_PORT
ListenAddress 127.0.0.1
HostKey $WORK/sshd/host_ed25519
HostKey $WORK/sshd/host_ecdsa
HostKey $WORK/sshd/host_rsa
PidFile $WORK/sshd/sshd.pid
AuthorizedKeysFile $WORK/sshd/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AcceptEnv GIT_PROTOCOL
SetEnv PATH=$GIT_EXEC/../../bin:$GIT_EXEC:/usr/local/bin:/usr/bin:/bin
EOF
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
"$SSHD" -f "$WORK/sshd/sshd_config" -E "$WORK/sshd/sshd.log"
FP=$(ssh-keygen -lf "$WORK/sshd/host_ed25519.pub" | awk '{print $2}')

# --- bare repositories ----------------------------------------------------------
mkrepo() { git init -q --bare -b main "$1"; git -C "$1" config uploadpack.allowFilter true; git -C "$1" config receive.fsckObjects true; }
mkrepo "$WORK/repos/alice/data.git"; mkrepo "$WORK/repos/bob/store.git"; mkrepo "$WORK/repos/carol/store.git"; mkrepo "$WORK/repos/dave/store.git"; mkrepo "$WORK/repos/alice/other.git"
git clone -q "$WORK/repos/alice/data.git" "$WORK/seed" 2>/dev/null
( cd "$WORK/seed" && git config user.email e2e@example.com && git config user.name e2e \
  && mkdir docs && echo hello > docs/readme.txt && printf '#!/bin/sh\necho hi\n' > run.sh && chmod +x run.sh \
  && ln -s docs/readme.txt link && git add -A && git commit -qm seed && git push -q origin main )

# --- fake github.com HTTPS side: bob's repositories are private, the others
#     public; dave only has a token (git over HTTPS for everything, no SSH key)
python3 "$HERE/fake_github.py" "$WORK/repos" "$GH_PORT" "tok-dave=dave" "bob" > "$WORK/fake_github.log" 2>&1 &
GH_PID=$!

# --- worker configuration (what `wrangler secret put SSH_KEYS` holds in production)
python3 - "$WORK" "$FP" "$SSH_PORT" "$GH_PORT" <<'EOF'
import getpass, json, sys
work, fp, port, gh = sys.argv[1:5]
key = lambda n: open(f"{work}/keys/{n}").read()
single = lambda t: "".join(l for l in t.strip().splitlines() if not l.startswith("-----"))
env = {
    # RESTRICT_BUCKETS: each account may only use its "buckets" (alice/other exists but is not listed)
    "SSH_KEYS": json.dumps({"alice": {"key": key("test_ed25519"), "buckets": ["data", "nope"]},
                            "bob": {"key": key("test_rsa_pem"), "buckets": ["store"]},
                            "carol": {"key": single(key("test_ecdsa")), "buckets": ["store"]},
                            "dave": {"token": "tok-dave", "secret": "dave-secret", "buckets": ["store"]}}),
    "RESTRICT_BUCKETS": "1",
    "SSH_HOST": "127.0.0.1", "SSH_PORT": port,
    "SSH_USER": getpass.getuser(), "SSH_HOST_FINGERPRINTS": fp,
    "REPO_PATH_TEMPLATE": f"{work}/repos/{{owner}}/{{repo}}.git", "MAX_OBJECT_SIZE": str(40 * 1024 * 1024), "DEBUG_HEADERS": "1",
    "GIT_HTTP_BASE": f"http://127.0.0.1:{gh}", "RAW_BASE_URL": f"http://127.0.0.1:{gh}/raw",
    "HTTP_REPO_TEMPLATE": "{owner}/{repo}", "SSH_KEEPALIVE_SECS": "20",
    "GITHUB_API_BASE": f"http://127.0.0.1:{gh}/api", "BENCH_ENDPOINT": "1",
    "PUBLIC_BUCKETS": json.dumps({"pub": "alice/data", "bobpub": "bob/store",
                                  "pubx": {"repo": "alice/data", "ref": "refs/data/xxx", "list": True}}),
    # The admin panel (test_admin.py): setup needs this token; Workers reload its configuration every second.
    "ADMIN_SETUP_TOKEN": "e2e-setup", "ADMIN_CONFIG_TTL_SECS": "1",
}
with open(f"{work}/dev.env", "w") as f:
    for k, v in env.items():
        f.write(f"{k}='{v}'\n")
EOF

# --- python clients ---------------------------------------------------------------
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q boto3 ${E2E_AWSCLI:+awscli}

# --- worker under wrangler dev ------------------------------------------------------
( cd "$ROOT" && exec npx --yes wrangler@4 dev --env-file "$WORK/dev.env" --port "$HTTP_PORT" --ip 127.0.0.1 \
    --persist-to "$WORK/state" > "$WORK/wrangler.log" 2>&1 ) &
WRANGLER_PID=$!
for _ in $(seq 1 300); do
  curl -s -o /dev/null "$ENDPOINT/" && break
  kill -0 "$WRANGLER_PID" 2>/dev/null || { cat "$WORK/wrangler.log"; exit 1; }
  sleep 1
done

export GH_ENDPOINT="http://127.0.0.1:$GH_PORT"
"$WORK/venv/bin/python" "$HERE/test_s3.py" "$WORK"
"$WORK/venv/bin/python" "$HERE/stress.py" "$WORK" | tee "$WORK/stress.out"
! grep -q FAIL "$WORK/stress.out"
"$WORK/venv/bin/python" "$HERE/efficiency.py" "$WORK"
"$WORK/venv/bin/python" "$HERE/test_admin.py" "$WORK"

if [ -n "${E2E_AWSCLI:-}" ]; then
  export AWS_ACCESS_KEY_ID=alice AWS_SECRET_ACCESS_KEY="$(grep -v -- ----- "$WORK/keys/test_ed25519" | tr -d '\n')"
  export AWS_DEFAULT_REGION=refs--data--cli AWS_EC2_METADATA_DISABLED=true
  aws() { "$WORK/venv/bin/aws" --endpoint-url "$ENDPOINT" "$@"; }
  mkdir -p "$WORK/sync/sub" && echo one > "$WORK/sync/1.txt" && head -c 9000000 /dev/urandom > "$WORK/sync/sub/big.bin"
  # Commit times have 1 s resolution: files written in the same second as the
  # upload would look newer than the remote copy, so age them a little.
  python3 -c 'import os, sys, time; [os.utime(p, (time.time() - 120,) * 2) for p in sys.argv[1:]]' "$WORK/sync/1.txt" "$WORK/sync/sub/big.bin"
  aws s3 sync --only-show-errors "$WORK/sync" s3://data/backup/
  [ -z "$(aws s3 sync "$WORK/sync" s3://data/backup/)" ] || { echo "FAIL second sync not a no-op"; exit 1; }
  aws s3 cp --only-show-errors s3://data/backup/sub/big.bin "$WORK/big.out" && cmp "$WORK/sync/sub/big.bin" "$WORK/big.out"
  aws s3 rm --only-show-errors --recursive s3://data/backup/
  echo "ok   aws cli sync / cp / rm"
fi
echo "e2e passed"
