"""A local stand-in for github.com's HTTPS side, serving the e2e bare repositories:

* smart HTTP (`/<owner>/<repo>.git/...`) through `git http-backend`;
* raw files (`/raw/<owner>/<repo>/<commit>/<path>`), with HEAD and Range;
* the REST API's `POST /api/repos/<owner>/<repo>/git/blobs` and
  `GET /api/repos/<owner>/<repo>/git/trees/<sha>[?recursive=1]` (token only).
  While a file `<repos root>/api-down` exists, the API answers 403.

Access rules mimic GitHub: repositories of PRIVATE owners need a token for
everything (401 on git endpoints, 404 on raw); pushes always need a token of
the owner. Tokens arrive as `Basic x-access-token:<token>` (git) or
`token <token>` (raw). `/__stats` returns request counters as JSON.

    python3 fake_github.py <repos root> <port> <token=owner,...> <private owner,...>
"""
import base64, collections, json, os, re, subprocess, sys, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT, PORT = sys.argv[1], int(sys.argv[2])
TOKENS = dict(t.split("=", 1) for t in sys.argv[3].split(",") if t)
PRIVATE = set(o for o in sys.argv[4].split(",") if o)
STATS = collections.Counter()
LOCK = threading.Lock()


def count(key):
    with LOCK:
        STATS[key] += 1


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, status, body=b"", headers=(), head=False):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def token_owner(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Basic "):
            user, _, token = base64.b64decode(auth[6:]).decode().partition(":")
            return TOKENS.get(token)
        if auth.startswith("token "):
            return TOKENS.get(auth[6:])
        if auth.startswith("Bearer "):
            return TOKENS.get(auth[7:])
        return None

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            out = bytearray()
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip(), 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return bytes(out)
                out += self.rfile.read(size)
                self.rfile.readline()
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        self.route(head=False)

    def do_HEAD(self):
        self.route(head=True)

    def do_POST(self):
        self.route(head=False)

    def route(self, head):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/__stats":
            return self.reply(200, json.dumps(STATS).encode(), [("Content-Type", "application/json")])
        if url.path.startswith("/raw/"):
            return self.raw(url.path[len("/raw/"):], head)
        m = re.fullmatch(r"/api/repos/([^/]+)/([^/]+)/git/(blobs|trees/([0-9a-f]{40}))", url.path)
        if m:
            return self.api(m.group(1), m.group(2), m.group(3), m.group(4), url.query)
        m = re.fullmatch(r"/([^/]+)/([^/]+)\.git(/.*)", url.path)
        if m:
            return self.git(m.group(1), m.group(2), m.group(3), url.query)
        self.reply(404, b"not found")

    def raw(self, rest, head):
        owner, repo, commit, path = (rest.split("/", 3) + ["", "", "", ""])[:4]
        count(f"raw {self.command} {owner}")
        if owner in PRIVATE and self.token_owner() != owner:
            return self.reply(404, b"404: Not Found", head=head)
        path = urllib.parse.unquote(path)
        git_dir = f"{ROOT}/{owner}/{repo}.git"
        spec = f"{commit}:{path}"
        t = subprocess.run(["git", "--git-dir", git_dir, "cat-file", "-t", spec], capture_output=True, text=True)
        if t.returncode != 0 or t.stdout.strip() != "blob":
            return self.reply(404, b"404: Not Found", head=head)
        data = subprocess.run(["git", "--git-dir", git_dir, "cat-file", "blob", spec], capture_output=True).stdout
        headers = [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "max-age=300"), ("Accept-Ranges", "bytes")]
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", ""))
        if m and (m.group(1) or m.group(2)):
            size = len(data)
            if m.group(1):
                start, end = int(m.group(1)), int(m.group(2)) if m.group(2) else size - 1
            else:
                start, end = max(size - int(m.group(2)), 0), size - 1
            end = min(end, size - 1)
            if start >= size or end < start:
                return self.reply(416, b"", [("Content-Range", f"bytes */{size}")], head=head)
            headers.append(("Content-Range", f"bytes {start}-{end}/{size}"))
            return self.reply(206, data[start:end + 1], headers, head=head)
        self.reply(200, data, headers, head=head)

    def api(self, owner, repo, what, sha, query):
        kind = "trees" if sha else "blobs"
        count(f"api {self.command} {kind} {owner}")
        body = self.body() if self.command == "POST" else b""
        if self.token_owner() != owner or os.path.exists(f"{ROOT}/api-down"):
            return self.reply(403, b'{"message":"Forbidden"}', [("Content-Type", "application/json")])
        git_dir = f"{ROOT}/{owner}/{repo}.git"
        if kind == "blobs" and self.command == "POST":
            data = base64.b64decode(json.loads(body)["content"])
            sha = subprocess.run(["git", "--git-dir", git_dir, "hash-object", "-w", "--stdin"],
                                 input=data, capture_output=True, check=True).stdout.decode().strip()
            out = {"sha": sha, "url": f"http://127.0.0.1:{PORT}/api/repos/{owner}/{repo}/git/blobs/{sha}"}
            return self.reply(201, json.dumps(out).encode(), [("Content-Type", "application/json")])
        if kind == "trees" and self.command == "GET":
            args = ["git", "--git-dir", git_dir, "ls-tree", "-l", "-z"]
            if "recursive=1" in query:
                args.append("-r")
            ls = subprocess.run(args + [sha], capture_output=True)
            if ls.returncode != 0:
                return self.reply(404, b'{"message":"Not Found"}', [("Content-Type", "application/json")])
            tree = []
            for rec in ls.stdout.split(b"\0"):
                if not rec:
                    continue
                meta, path = rec.split(b"\t", 1)
                mode, typ, oid, size = meta.decode().split()
                item = {"path": path.decode(), "mode": mode, "type": typ, "sha": oid, "url": "u"}
                if typ == "blob":
                    item["size"] = int(size)
                tree.append(item)
            out = {"sha": sha, "url": "u", "tree": tree, "truncated": False}
            return self.reply(200, json.dumps(out).encode(), [("Content-Type", "application/json")])
        self.reply(404, b'{"message":"Not Found"}')

    def git(self, owner, repo, rest, query):
        service = "git-receive-pack" if "receive-pack" in rest + query else "git-upload-pack"
        count(f"{service} {self.command} {owner}")
        who = self.token_owner()
        if (owner in PRIVATE or service == "git-receive-pack") and who != owner:
            status = 403 if self.headers.get("Authorization") else 401
            return self.reply(status, b"denied", [("WWW-Authenticate", 'Basic realm="GitHub"')])
        body = self.body()
        env = dict(os.environ,
                   GIT_PROJECT_ROOT=ROOT, GIT_HTTP_EXPORT_ALL="1", PATH_INFO=f"/{owner}/{repo}.git{rest}",
                   QUERY_STRING=query, REQUEST_METHOD=self.command, CONTENT_LENGTH=str(len(body)),
                   CONTENT_TYPE=self.headers.get("Content-Type", ""), REMOTE_USER=who or "", REMOTE_ADDR="127.0.0.1")
        if self.headers.get("Git-Protocol"):
            env["HTTP_GIT_PROTOCOL"] = self.headers["Git-Protocol"]
        out = subprocess.run(["git", "http-backend"], input=body, capture_output=True, env=env).stdout
        head, _, payload = out.partition(b"\r\n\r\n")
        status, headers = 200, []
        for line in head.decode().split("\r\n"):
            k, _, v = line.partition(": ")
            if k.lower() == "status":
                status = int(v.split()[0])
            elif k:
                headers.append((k, v))
        self.reply(status, payload, headers)


ThreadingHTTPServer.daemon_threads = True
ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
