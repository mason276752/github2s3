# github2s3

[English](README.md) | 繁體中文

把 GitHub repository 變成 S3 相容的物件儲存。部署在 Cloudflare Workers，用 Rust 撰寫並編譯成 wasm。
Worker 透過 **SSH**（Workers 的 TCP socket）直接和 GitHub 的 `git-upload-pack` / `git-receive-pack` 溝通，
**每一次寫入都是一個 commit**，而且只抓取請求真正需要的物件，從不下載歷史。

| S3 參數 | 對應到 |
| --- | --- |
| Access Key ID | GitHub 帳號／組織（repo owner） |
| Secret Access Key | 該帳號的 SSH 私鑰 |
| Bucket | repository 名稱 |
| Region | branch 或任意 ref（不存在時，第一次寫入會自動建立） |

```
S3 clients ──▶ 前端 Worker（每個邊緣節點）
                 │  ├ 依 access key + bucket 路由
                 │  └ GetObject 的內容從邊緣快取回應（blob 以 oid 定址，永不過期）
                 ▼
               Durable Object（每個 repo 一個，放在靠近 GitHub 的 enam）
                 ├ SigV4 驗證、S3 ↔ git tree 轉換
                 ├ SSH 連線池（常駐的 protocol v2 upload-pack channel）
                 ├ commit / tree / blob metadata 快取（全部以 oid 為 key）
                 ├ 每個 ref 一個寫入佇列：併發寫入合併成一個 commit
                 └ multipart 分段暫存在 SQLite storage
                 ▼ SSH :22（curve25519、chacha20-poly1305 / AES-GCM、host key 固定為 GitHub 公佈的指紋）
               github.com
```

## 一個必須知道的設計重點

AWS SigV4 **從不在網路上傳送 Secret Access Key**，client 只送出用它算出來的 HMAC 簽章。
因此 Worker 必須事先持有每個帳號的私鑰，才能（1）驗證簽章、（2）用它 SSH 到 GitHub。
私鑰以加密的 Worker secret `SSH_KEYS` 保存；client 端把**同一把私鑰**當作 Secret Access Key。

Secret Access Key 接受以下任一種寫法（都對應同一把 key）：

* 完整 PEM 文字（含或不含結尾換行）
* **單行形式**：PEM 去掉頭尾兩行與所有換行後的 base64 字串（最方便放進 `~/.aws/credentials`）
* 把 PEM 直接貼進 GUI 工具的單行輸入框（換行被刪掉或變成空格）也可以

```sh
# 產生單行形式
sed '1d;$d' ~/.ssh/id_ed25519 | tr -d '\n'
```

## 效能設計：只做客戶要的事

| 每個請求原本要做的 | 現在 |
| --- | --- |
| TCP + SSH 握手 + 公鑰驗證（約 5 RTT） | Durable Object 的連線池重複使用，**0** |
| 開 channel、exec `git-upload-pack` | 常駐 channel；`ls-refs` 用預先開好的 channel 並把 exec 與請求一起送出（pipeline） |
| 讀取時抓整個 branch 的所有 tree | 只沿著 key 的路徑抓需要的 tree（`want <tree>` + `filter tree:0` = 剛好 1 個物件），而且以 oid 快取 |
| 寫入前先讀 ref 和 tree | 不讀：用記憶體中的 head 與 tree 直接 push；`receive-pack` 的 ref 廣告本身就是免費的最新狀態，舊了就重算一次 |
| N 個併發寫入 = N 次 push + CAS 衝突重試 | 同一個 ref 的寫入排隊合併：**N 個寫入 → 1 個 commit、1 次 push** |
| GET 每次從 GitHub 拉 blob | 邊緣 Cache API（依 blob oid）→ Durable Object 記憶體 → 才去 GitHub |
| HEAD / List 需要大小與 MD5 | 寫入時就記下；以 oid 存在記憶體與（可選的）KV |
| Multipart：parts 推到 git、完成時拉回來再推一次（3 倍流量） | parts 存在 Durable Object 的 SQLite，資料只送往 GitHub **一次** |
| 已壓縮的內容（jpg/png/zip/mp4…）也做 deflate | 依 magic bytes / 熵判斷，直接 store，省下 wasm CPU |

### git 的原子技巧

* **永不抓歷史**：抓 commit 時一律 `deepen 1`；抓 tree 用 `filter blob:none` 或 `filter tree:0`。
* **被明確要求的物件不會被 filter 過濾**：`want <tree-oid>` + `filter tree:0` 只回傳那一個 tree，
  讓讀取 `a/b/c.txt` 只需要 root、`a`、`a/b` 三個 tree。
* **外部 push 的增量更新**：先以 `deepen 1` + `filter tree:0` 只拿 commit；若它所有的 parent 的 tree 都已快取，
  再以 `have <parents>` + `filter blob:none`（不加 `deepen`）取得**剛好變動的 tree**。
  （實測：git 在有 `deepen` 時會忽略 `have`；而 `deepen-since` 在時間戳相同或倒退時會讓 upload-pack 直接失敗，所以採用這個兩段式做法。）
* **`ls-refs` 一定在新的 git 程序裡執行**：長時間存活的 `git-upload-pack` 會快取 loose refs，
  在自己 push 之後會回報舊的 head。物件是不可變的，所以 `fetch` 仍走常駐 channel。
* **compare-and-swap push**：push 時帶上舊的 commit id，`receive-pack` 會原子地拒絕過期的更新；
  連線在送出後中斷時，會重新讀取 ref 確認 commit 是否已經生效，避免重複寫入。
* **內容相同不產生 commit**：tree 沒變就不 push；伺服器已有的 blob 不重送。

可設定 `DEBUG_HEADERS=1`，回應會帶 `x-github2s3-stats`（連線數、ls-refs、fetch、push、commit 次數），
`tests/e2e/efficiency.py` 就是用它驗證上表。

## 部署

先準備一把**沒有密碼**的 SSH key，並給它目標 repo 的寫入權限：

* 單一 repo：Repo → Settings → Deploy keys → 勾選 **Allow write access**（GitHub 的 deploy key 只能綁一個 repo）
* 多個 repo：加到某個（機器人）帳號的 SSH keys

> 建議使用 **Workers Paid**：SSH、SHA-1/MD5、zlib 都在 wasm 裡執行。建議用 **Ed25519** 金鑰（RSA 簽章在 wasm 裡慢很多）。
> 兩種部署方式擇一即可，不要混用，否則會互相覆蓋設定。

### 方式一：Terraform（`deploy/terraform`）

會建立：Worker（JS + wasm 兩個 module）、Durable Object（SQLite，含 migration）、
`BLOB_META` KV namespace、`workers.dev` 子網域，以及可選的自訂網域。

```sh
# 1. API token：Account › Workers Scripts: Edit、Account › Workers KV Storage: Edit；
#    使用自訂網域時，另需該 zone 的 Workers Routes 權限
export CLOUDFLARE_API_TOKEN=...

# 2. 設定
cp deploy/terraform/terraform.tfvars.example deploy/terraform/terraform.tfvars
$EDITOR deploy/terraform/terraform.tfvars      # account_id、ssh_key_files、custom_domain …

# 3. 部署（先編譯 wasm，再 terraform apply）
make tf-init
make deploy
terraform -chdir=deploy/terraform output endpoint
```

* `ssh_key_files = { "<GitHub 帳號>" = "~/.ssh/xxx" }` 會在 plan 時讀取私鑰並存成 `SSH_KEYS` secret；
  CI 可改用 `TF_VAR_ssh_keys_json` 直接傳入完整 JSON。**私鑰會進入 Terraform state**，
  請使用有加密的 remote backend（`versions.tf` 有說明）。
* 兩者都不設定時，Terraform 不管理 `SSH_KEYS`（`keep_bindings = ["secret_text"]`），
  改用 `npx wrangler secret put SSH_KEYS --name github2s3` 設定，之後的 apply 會保留它。
* `buckets = { "<GitHub 帳號>" = ["repo-a", "repo-b"] }`：ListBuckets 要回傳的 repo（SSH 無法列出 repo，
  而 GUI 工具通常從 bucket 清單開始）。
* 其他設定放在 `settings`（對應下方「設定」表格），例如 `HEAD_CACHE_MS`、`MAX_OBJECT_SIZE`。
* 需要 cloudflare provider **≥ 5.30.0**：它在每次上傳前讀取 Worker 目前的 migration tag，
  已套用的 Durable Object migration 不會重送，所以重複 `apply` 是安全的。
* 邊緣的 Cache API 只在自訂網域上生效，建議設定 `custom_domain`。
* **部署後的版本切換**：仍在處理請求的 Durable Object 會繼續執行舊版程式，閒置被回收後才換成新版
  （實測需要數分鐘）。設定 `DEBUG_HEADERS=1` 時，`x-github2s3-stats` 的 `build=` 會顯示目前執行的版本
  （`make build` 會把 commit 與建置時間寫進去）。
* provider 5.30 在「只有 wasm 變更」的更新時會誤報 `Provider produced inconsistent result`（`etag`），
  `main.tf` 把 wasm 的 SHA-256 以註解附加在主模組最後來避開，`apply` 可正常結束。
* `terraform.tfstate` 內含私鑰，已列入 `.gitignore`；請勿提交。

### 方式二：wrangler

```sh
jq -n --rawfile k ~/.ssh/github2s3_ed25519 '{"my-github-user": $k}' | npx wrangler secret put SSH_KEYS
npx wrangler deploy        # 依 wrangler.toml 建立 Durable Object 與 migration
```

`SSH_KEYS` 的值也可以是物件：`{"key": "<私鑰>", "buckets": ["repo-a","repo-b"], "secret": "<額外接受的短 secret>"}`。
`buckets` 會出現在 ListBuckets 的結果裡（SSH 無法列出 repo）。KV 快取可在 `wrangler.toml` 綁定為 `BLOB_META`（可選）。

## Region → ref 規則

| Region | ref |
| --- | --- |
| `auto`、`us-east-1`、空字串 | repo 的預設分支（HEAD 指向的分支） |
| `main` | `refs/heads/main` |
| `feature/login` | `refs/heads/feature/login` |
| `refs/heads/master`、`refs/data/xxx` | 原樣使用 |
| `refs--data--xxx`、`feature--login` | `--` 代表 `/`（給只允許 DNS 格式 region 的 client，例如 boto3、AWS CLI、AWS SDK for JS） |

ref 名稱依 `git check-ref-format` 規則驗證。對不存在的 ref：讀取視為空 bucket，第一次寫入會以 root commit 建立它。

## Client 設定範例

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
secret_access_key = <單行形式私鑰>
region = refs--data--backup
force_path_style = true
```

預設使用 path-style（`/bucket/key`）。若要 virtual-hosted style，設定 `S3_VHOST_DOMAIN` 並把 `*.<domain>` 路由到 Worker。

## 支援的操作

| 類別 | 操作 |
| --- | --- |
| 物件 | GetObject（Range、條件式請求、`response-*` 覆寫、`versionId`=commit SHA）、HeadObject、PutObject（`If-None-Match: *`）、CopyObject（同 repo 不重傳資料，也可跨 repo、指定 `versionId`）、DeleteObject、DeleteObjects（一次 commit） |
| 列表 | ListObjects v1／v2（prefix、任意 delimiter、分頁、`encoding-type=url`、`start-after`） |
| Multipart | Create／UploadPart／Complete／Abort／ListParts／ListMultipartUploads |
| Bucket | HeadBucket、CreateBucket（ref 不存在時建立空 commit）、DeleteBucket（只在 tree 為空時刪除 ref）、GetBucketLocation、GetBucketVersioning、ListBuckets |
| 驗證 | SigV4 header、presigned URL、`aws-chunked`（含 chunk 簽章與 trailer checksum）、`Content-MD5` |

* 每次寫入（或一批合併的寫入）是一個 commit，訊息如 `PutObject photos/a.jpg`；合併的批次會列出每一筆。
  批次中某筆失敗（例如 `If-None-Match` 不成立）只影響那一筆。
* 覆寫可執行檔時保留 `100755`；symlink 以其目標路徑作為內容；submodule 不列出。
* `x-amz-version-id` 回傳 commit SHA，可用 `versionId=<sha>` 讀取歷史版本。

## 一致性

* 經由本服務的寫入：寫入完成後立即可讀（read-after-write），同一個 repo 的所有請求都經過同一個 Durable Object。
* 直接用 git push 的變更：預設每次讀取都以 `ls-refs` 確認 head（`HEAD_CACHE_MS=0`）。
  設為例如 `1000` 可讓高讀取量時共用 1 秒內的結果（同一時間的請求本來就會共用同一次 `ls-refs`）。

## 限制

* **物件大小**：預設上限 50 MiB（`MAX_OBJECT_SIZE`）。GitHub 拒絕 >100 MiB 的檔案，Workers 記憶體只有 128 MB。
* **Metadata 不保存**：`Content-Type` 依副檔名推測，`x-amz-meta-*`、tagging、ACL 不支援。
* **LastModified** 是該 ref 最新 commit 的時間，精度為秒。
* **ETag** 是內容的 MD5；multipart 完成後的回應是 `md5-N` 格式，之後 HEAD 會是整個內容的 MD5。
* git 樹狀結構無法同時存在 `a` 與 `a/b`、空路徑段（`a//b`）、`.`、`..`、`.git`；以 `/` 結尾的空「資料夾物件」視為 no-op。
* 不是經由本服務寫入的物件，第一次列表／HEAD 時需要下載 blob 才知道大小與 MD5（之後就快取了）。
* 未完成的 multipart upload 不會自動過期（需要 Abort）。
* `UploadPartCopy`、物件鎖、生命週期等未實作（回傳 `501 NotImplemented`）。

## 設定

| 變數 | 預設 | 說明 |
| --- | --- | --- |
| `SSH_KEYS`（secret） | — | `{"帳號": "私鑰"}` |
| `SSH_HOST` / `SSH_PORT` / `SSH_USER` | `github.com` / `22` / `git` | 被封鎖 22 port 時可用 `ssh.github.com` / `443` |
| `SSH_HOST_FINGERPRINTS` | GitHub 公佈的三組 SHA256 指紋 | 逗號分隔；`*` 代表不驗證（不安全） |
| `SSH_POOL_SIZE` | `4` | 每個 repo 的 SSH 連線數上限 |
| `SSH_IDLE_SECS` | `50` | 閒置超過此秒數的連線會重建 |
| `DO_LOCATION_HINT` | `enam` | Durable Object 的位置提示（GitHub 的 SSH 在北美東部） |
| `HEAD_CACHE_MS` | `0` | 讀取時可接受的 ref head 年齡 |
| `TREE_CACHE_MB` / `BLOB_CACHE_MB` | `32` / `16` | 每個 repo 的記憶體快取上限 |
| `REPO_PATH_TEMPLATE` | `{owner}/{repo}.git` | |
| `DEFAULT_BRANCH_REGIONS` | `auto,us-east-1` | 這些 region 對應預設分支 |
| `MAX_OBJECT_SIZE` | `52428800` | 位元組 |
| `MAX_FETCH_BYTES` | `max(2×MAX_OBJECT_SIZE, 96 MiB)` | 單次 fetch 解壓後的總量上限 |
| `COMMIT_NAME` / `COMMIT_EMAIL` | `github2s3` / `github2s3@users.noreply.github.com` | |
| `S3_VHOST_DOMAIN` | — | 啟用 virtual-hosted style |
| `CORS_ALLOW_ORIGIN` | `*` | 允許的 origin（逗號分隔）；`off` 關閉。請求仍需有效簽章，瀏覽器版 S3 工具需要它 |
| `DEBUG_HEADERS` | — | `1` 時回應附上 `x-github2s3-stats` |
| `BLOB_META`（KV 綁定） | — | blob 大小／MD5 的持久快取 |

## 開發與測試

```sh
cargo test                          # 單元測試（含 AWS 官方 SigV4 測試向量）
tests/e2e/run.sh                    # 本機 sshd + bare repos + wrangler dev（含 Durable Object）+ boto3
E2E_AWSCLI=1 tests/e2e/run.sh       # 另外測 AWS CLI（sync / cp / rm）
cargo run --example probe -- github.com 22 ~/.ssh/id_ed25519 owner/repo.git   # 原生 SSH + ls-refs 探測
```

端對端測試會在暫存目錄建立私有 `sshd`（127.0.0.1:2222）、測試金鑰與 bare repos，用真正的 workerd runtime
執行前端 Worker 與 Durable Object，涵蓋功能（52 項）、併發與大物件，以及 `efficiency.py` 的效能指標，
最後對每個 repo 跑 `git fsck --strict`。

## 程式結構

```
src/ssh/            SSH client：KEX、AEAD 加密、公鑰驗證、多路 channel、pipelined exec
src/git/            pkt-line、protocol v2 fetch/ls-refs、receive-pack push、串流 packfile 解析／寫入、tree 編輯與列表
src/service.rs      每個 repo 的服務：連線池、head 追蹤、oid 快取、寫入合併（group commit）
src/s3/             SigV4、XML、路由與各項 S3 操作
src/worker_entry.rs 前端 Worker（路由、邊緣快取）與 Durable Object（SQLite multipart 暫存）
deploy/terraform/   Terraform 部署（Worker、Durable Object、KV、網域）
```
