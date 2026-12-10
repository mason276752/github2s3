# github2s3

[English](README.md) | 繁體中文

把 GitHub repository 變成 S3 相容的物件儲存。部署在 Cloudflare Workers，用 Rust 撰寫並編譯成 wasm。
Worker 直接和 GitHub 的 `git-upload-pack` / `git-receive-pack` 溝通：能用 **HTTPS**（git smart HTTP）就用 HTTPS，
否則走 **SSH**（Workers 的 TCP socket）；物件內容優先從 `raw.githubusercontent.com` 取得。
**每一次寫入都是一個 commit**，而且只抓取請求真正需要的物件，從不下載歷史。

| S3 參數 | 對應到 |
| --- | --- |
| Access Key ID | GitHub 帳號／組織（repo owner） |
| Secret Access Key | 帳號的 Secret Access Key，或它使用的 SSH 私鑰（帳號私鑰，或 bucket 的 deploy key） |
| Bucket | repository 名稱 |
| Region | branch 或任意 ref（不存在時，第一次寫入會自動建立） |

```
S3 clients ──▶ 前端 Worker（每個邊緣節點）
                 │  ├ 依 access key + bucket 路由（未簽章的 GET/HEAD：依公開 bucket）
                 │  └ GetObject 的內容依序取自：邊緣快取 → raw.githubusercontent.com（以 commit 定址）
                 │    → Durable Object；前兩者的內容不經過 wasm
                 ▼
               Durable Object（每個 repo 一個，放在靠近 GitHub 的 enam）
                 ├ SigV4 驗證、S3 ↔ git tree 轉換
                 ├ git smart HTTP（TLS 由 runtime 處理），或 SSH 連線池（常駐的 protocol v2 upload-pack channel）
                 ├ commit / tree / blob 大小快取（全部以 oid 為 key）
                 ├ 每個 ref 一個寫入佇列：併發寫入合併成一個 commit
                 └ multipart 分段暫存在 SQLite storage
                 ▼ HTTPS，或 SSH :22（curve25519、chacha20-poly1305 / AES-GCM、host key 固定為 GitHub 公佈的指紋）
               github.com
```

## 存取控制

* 有簽章的請求由**前端 Worker 先驗證簽章**（只是幾次 HMAC），不明帳號、錯誤簽章、過期的請求在邊緣就被拒絕，
  不會建立 Durable Object，也不會解析私鑰；Durable Object 內會再驗一次，並檢查 body。
* 預設情況下，帳號 key（或 token）在 GitHub 上能存取的 `<帳號>/<repo>` 都能當 bucket，帳號的 Buckets 只是 ListBuckets 的顯示清單。
  設定 `RESTRICT_BUCKETS=1` 後，它變成允許清單，其他 repo 回 `403 AccessDenied`。
* bucket 的 deploy key 只能簽這個 bucket 的請求（以及 ListBuckets），不會打開同帳號的其他 bucket。
* 最根本的限制在 GitHub 端：用只綁一個 repo 的 deploy key，或只選需要 repo 的 fine-grained PAT。
* 匿名請求只能讀[管理後台](#管理後台)設定的公開 bucket（不受 `RESTRICT_BUCKETS` 影響）。

## 一個必須知道的設計重點

AWS SigV4 **從不在網路上傳送 Secret Access Key**，client 只送出用它算出來的 HMAC 簽章。
因此 Worker 必須事先持有每個帳號的私鑰，才能（1）驗證簽章、（2）用它 SSH 到 GitHub。
私鑰在[管理後台](#管理後台)輸入，存在它的 Durable Object 儲存空間；client 端把**同一把私鑰**當作 Secret Access Key：
帳號私鑰可用於該帳號所有 bucket，bucket 的 deploy key 只能用於那個 bucket。
帳號也可以另外設定 Secret Access Key（只有 token 的帳號必須設定）。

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
| GET 每次從 GitHub 拉 blob | 邊緣 Cache API（依 blob oid）→ `raw.githubusercontent.com`（以 commit SHA 定址，串流給 client，不進 wasm）→ 才用 git 抓 |
| HEAD / List 需要大小與 MD5 | ETag 就是 blob 的 git oid（git 本來就要算），只需要大小：寫入時記下，存在記憶體與（可選的）KV；不知道的少量物件用 raw 的 HEAD 取得 |
| Multipart：parts 推到 git、完成時拉回來再推一次（3 倍流量） | parts 存在 Durable Object 的 SQLite，資料只送往 GitHub **一次** |
| push 時對每個 blob 做 deflate（wasm 裡最貴的一步） | 預設以 zlib stored block 送出（只複製並算 checksum），GitHub 端會自行重新打包；`PACK_COMPRESSION=auto` 恢復壓縮 |
| SSH 的金鑰交換、簽章、每 byte 的加解密都在 wasm 裡 | 能用 HTTPS 就用（公開 repo 匿名讀取；帳號有 token 時讀寫都走 HTTPS），TLS 由 runtime 處理 |
| 收到的 pack 再算一次 SHA-1 checksum | 傳輸層（SSH MAC / TLS）已保證完整性，略過 |
| 大檔案寫入要算兩次 SHA-1（blob id 與 pack checksum） | 有 token 時，≥ `API_BLOB_MIN_BYTES`（預設 1 MiB）的 blob 用 REST API（`POST /git/blobs`）上傳，由 GitHub 計算 id；之後的 push 只帶 tree 與 commit。wasm 裡只剩 base64 |
| 列出外部寫入的檔案要逐一查大小 | 有 token 時，一次 REST tree 列表（`GET /git/trees`）取得整個目錄的大小 |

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

可設定 `DEBUG_HEADERS=1`，回應會帶 `x-github2s3-stats`（SSH 連線數、ls-refs、fetch、push、commit、HTTP 請求、raw HEAD 次數），
GetObject 另外帶 `x-github2s3-source`（`cache` / `raw` / `repo`），`tests/e2e/efficiency.py` 就是用它驗證上表。

### 傳輸方式

| 操作 | 預設（`GIT_TRANSPORT=auto`） |
| --- | --- |
| 讀取（ls-refs、tree、blob） | HTTPS：公開 repo 匿名、私有 repo 用帳號的 token；被拒絕（私有且沒有 token）時改走 SSH，5 分鐘後再試 |
| 寫入（push） | 帳號有 token 時走 HTTPS（pack 以串流送出），否則 SSH |
| GetObject 的內容 | `raw.githubusercontent.com/<owner>/<repo>/<commit>/<key>`（私有 repo 帶 token）；失敗時改由 Durable Object 用 git 讀取 |

| 大 blob 上傳、目錄大小列表 | 帳號有 token 時用 GitHub REST API；失敗（含速率限制）時退回 git，並停用 API 1 分鐘 |

帳號同時設定 token 時，完全不需要 SSH，也就沒有 SSH 握手的成本。`GIT_TRANSPORT=ssh` 回到只用 SSH。
GitHub 對建立內容的 REST 請求有次要速率限制（一般為每分鐘 80 次、每小時 500 次），所以只有大檔案走 API。

### 量測 CPU

設定 `BENCH_ENDPOINT=1` 後，`GET /__bench?mb=8` 會在目前的 runtime 裡量測各種逐 byte 運算（SHA-1、base64、
push 用的 pack、deflate、inflate、REST tree JSON 解析……）每 MB 花多少毫秒，並估算一次 PUT 在 `budget_ms`（預設 10）內
最多能處理多大的檔案（經 git 與經 REST API 兩種）。Workers 的時鐘只在 I/O 時前進，所以每次量測以 timer 結束，
精度 1 ms；`?op=sha1` 只做一項運算，這個請求在 Workers Observability 裡的 CPU time 就是精確值。
只在除錯時開啟（它會刻意耗用 CPU），可依結果調整 `API_BLOB_MIN_BYTES`。

## 部署

先部署 Worker，再到[管理後台](#管理後台)新增帳號。使用 SSH 時，準備**沒有密碼**、可寫入目標 repo 的 key：

* 每個 repo 各一把：Repo → Settings → Deploy keys → 勾選 **Allow write access**。GitHub 的 deploy key 只能綁一個 repo，
  所以後台裡每個 bucket 都可以有自己的 deploy key。後台也能直接**產生**：Worker 產生 Ed25519 金鑰並保存私鑰，
  只顯示公鑰讓你複製到 GitHub。
* 多個 repo 共用一把：加到某個（機器人）帳號的 SSH keys，並在後台設為帳號的 SSH 私鑰。

另外可以為帳號設定 **GitHub personal access token**，讓 git 走 HTTPS、並能從 `raw.githubusercontent.com`
下載私有 repo 的檔案。建議用 **fine-grained PAT**：只選需要的 repo，Repository permissions 給 **Contents: Read and write**
（涵蓋 git over HTTPS、raw 下載，以及 REST 的 blob 與 tree）。classic PAT 也可以（scope `repo`，只有公開 repo 時 `public_repo`），
但它能存取帳號下所有 repo。GitHub App 的 installation token 一小時就過期，而這裡不會自動更新，所以不能用。
PAT 到期後到管理後台換新（期間 HTTPS 與 REST API 會失敗並退回 SSH）。
只有 token 的帳號不需要 SSH key，這時 Secret Access Key 是另外設定的 `secret`。

> 建議使用 **Workers Paid**：SHA-1 與（SSH 時的）加密仍在 wasm 裡執行，MB 級的寫入與 multipart 完成會超過 Free 方案的 10 ms CPU。
> 使用 token（HTTPS）、讀取走 raw、blob 不壓縮之後，小檔案與快取命中的請求在 Free 方案也比較撐得住。
> 用 SSH 時建議用 **Ed25519** 金鑰（RSA 簽章在 wasm 裡慢很多）。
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
$EDITOR deploy/terraform/terraform.tfvars      # account_id、admin_setup_token、custom_domain …

# 3. 部署（先編譯 wasm，再 terraform apply）
make tf-init
make deploy
terraform -chdir=deploy/terraform output endpoint
```

* 帳號與公開 bucket 不在 Terraform 裡：第一次部署後到管理後台新增，私鑰與 token 不會進入 Terraform state。
* `admin_setup_token` 會成為 `ADMIN_SETUP_TOKEN` secret（見[第一次使用](#管理後台)）。沒有設定它時，
  用 `npx wrangler secret put` 設定的 `ADMIN_SETUP_TOKEN` 在 apply 後會保留（`keep_bindings = ["secret_text"]`）。
* 從使用 `SSH_KEYS` 的舊版升級：它已不再被讀取，但 Terraform 不會把這個 secret 從 Worker 上移除，裡面仍有私鑰。
  請用 `npx wrangler secret delete SSH_KEYS --name github2s3` 刪除。
* 其他設定放在 `settings`（對應下方「設定」表格），例如 `HEAD_CACHE_MS`、`MAX_OBJECT_SIZE`。
* 需要 cloudflare provider **≥ 5.30.0**：它在每次上傳前讀取 Worker 目前的 migration tag，
  已套用的 Durable Object migration 不會重送，所以重複 `apply` 是安全的。
* 邊緣的 Cache API 只在自訂網域上生效，建議設定 `custom_domain`。
* **部署後的版本切換**：仍在處理請求的 Durable Object 會繼續執行舊版程式，閒置被回收後才換成新版
  （實測需要數分鐘）。設定 `DEBUG_HEADERS=1` 時，`x-github2s3-stats` 的 `build=` 會顯示目前執行的版本
  （`make build` 會把 commit 與建置時間寫進去）。
* provider 5.30 在「只有 wasm 變更」的更新時會誤報 `Provider produced inconsistent result`（`etag`），
  `main.tf` 把 wasm 的 SHA-256 以註解附加在主模組最後來避開，`apply` 可正常結束。
* `terraform.tfstate` 內含管理後台的設定權杖，已列入 `.gitignore`；請勿提交。

### 方式二：wrangler

```sh
npx wrangler secret put ADMIN_SETUP_TOKEN   # 建議：一串長的隨機字串，請保存好
npx wrangler deploy                          # 依 wrangler.toml 建立 Durable Object 與 migration
```

接著到[管理後台](#管理後台)新增帳號與公開 bucket。KV 快取可在 `wrangler.toml` 綁定為 `BLOB_META`（可選）。

## 管理後台

靜態網頁（`web/`）可以管理帳號（Access Key ID、PAT、Secret Access Key、帳號 SSH 私鑰，以及各自可有 deploy key 的
Buckets）、公開 bucket 與設定，不用重新部署。帳號與公開 bucket 只存在這裡。`.github/workflows/pages.yml` 會把它部署到 GitHub Pages，網頁再呼叫 Worker 的 `/__admin/*` API。

```
瀏覽器（GitHub Pages，web/）──HTTPS + bearer token──▶ 前端 Worker /__admin/*
                                                          ▼
                                     Durable Object「__github2s3_admin」（SQLite）
                                     管理員、登入工作階段、儲存的設定
                                                          │ 快取 ADMIN_CONFIG_TTL_SECS
                                                          ▼
              前端 Worker 與各 repo 物件：帳號、公開 bucket、設定（覆蓋環境變數）
```

**部署網頁**

1. Settings → Pages → Source 選 **GitHub Actions**。
2. 可選：Settings → Secrets and variables → Actions → **Variables** 新增 `GITHUB2S3_ENDPOINT` = Worker 網址
   （連線畫面會預先填好）。
3. 推送 `web/` 底下的變更到 `main`，或手動執行 workflow。網址是 `https://<user>.github.io/<repo>/`。

網頁沒有建置步驟也沒有相依套件，放在哪裡都能用（例如 `python3 -m http.server -d web`）；
加上 `?endpoint=https://s3.example.com` 可以預先填入端點。

**第一次使用**

* 開啟網頁、輸入 Worker 網址。還沒有管理員的 Worker 會顯示**首次設定**：設定使用者名稱與密碼（至少 8 個字元），
  之後都用它登入。
* **最先完成設定的人就是管理員。** 建議部署前先設定 `ADMIN_SETUP_TOKEN` secret
  （`npx wrangler secret put ADMIN_SETUP_TOKEN`，或 Terraform 的 `admin_setup_token`），首次設定就必須輸入它。
  同一個權杖也能重設忘記的帳密（登入畫面的「忘記密碼？」），已儲存的設定會保留。
* `ADMIN_ORIGINS` 限制可以呼叫管理 API 的來源（例如 `https://you.github.io`）。

**運作方式**

* 帳號與公開 bucket 只來自後台（不再讀取 `SSH_KEYS` 與 `PUBLIC_BUCKETS`）。後台的設定值取代同名環境變數；
  `ADMIN*` 只能在環境變數設定，後台不會把自己鎖在外面。
* **Deploy key**：GitHub 的 deploy key 只能綁一個 repo，所以每個 bucket 都可以有自己的私鑰。存取某個 repo 時，
  Worker 用該 bucket 的 deploy key，沒有就用帳號私鑰（有 PAT 時 git 本來就走 HTTPS）。S3 用戶端可以用帳號的
  Secret Access Key 或帳號私鑰簽所有 bucket，deploy key 只能簽它自己的 bucket。帳號必須有用戶端能簽章的憑證，
  而且每個 bucket 都要能連到 GitHub。跨 repo 的 CopyObject 走 SSH 時需要兩個 repo 都能用的 key（帳號私鑰）或 PAT。
* **後端產生金鑰**：bucket 的 deploy key 或帳號私鑰都可以按「產生新金鑰」，儲存時由 Worker 產生 Ed25519 金鑰。
  私鑰只存在後端、不會回傳；後台接著列出公鑰，並附上該 repo「Add deploy key」頁面的連結（記得勾選
  **Allow write access**），之後在編輯畫面也能再複製。因為沒有人持有後端產生的私鑰，用戶端不能用它簽章，
  所以這種帳號需要設定 Secret Access Key（或另外上傳你持有的私鑰）。
* 每次儲存都會驗證（解析私鑰、建立完整設定）並遞增版本；以舊版本為基礎的儲存會得到 `409`，網頁會重新載入。
  變更在 `ADMIN_CONFIG_TTL_SECS`（10 秒）內生效：前端 Worker 的 isolate 會在背景重新載入，並把使用的版本傳給
  repo 物件，repo 物件也會重新載入，並用新的憑證建立連線。
* 秘密只能寫入：API 不會回傳私鑰、PAT 或 secret，只回傳金鑰類型、指紋與**公鑰**（可加為 deploy key），
  以及 PAT 的前後四個字元。
* 密碼以 PBKDF2-HMAC-SHA256 儲存（10,000 次，符合 Workers 的 CPU 限制）。登入工作階段是隨機的 256 位元
  bearer token，以雜湊儲存，有效 12 小時。連續失敗 5 次後鎖定 30 秒，之後每次加倍，最長 15 分鐘。
  變更密碼會登出其他所有工作階段。
* 狀態存在既有 `RepoObject` 類別的另一個物件（`__github2s3_admin`）的儲存空間，不需要新的綁定或 migration。
  裡面有私鑰與 token：能存取 Cloudflare 帳號的人都讀得到。
* `/__admin/` 底下沒有簽章的請求會交給後台；對名為 `__admin` 的 repo 的已簽章 S3 請求仍然正常。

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

## 公開 bucket（匿名讀取）

在管理後台設定的公開 bucket 可以**不簽章**讀取，每個名稱對應到一個 `owner/repo`、ref，以及是否允許列出
（就像 AWS 的 public-read bucket）：

| 名稱 | owner/repo | Ref | 允許列出 |
| --- | --- | --- | --- |
| `photos` | `alice/photos` | （預設分支） | 否 |
| `assets` | `alice/site` | `refs/data/assets` | 否 |
| `docs` | `alice/docs` | `gh-pages` | 是 |

```sh
curl https://s3.example.com/photos/2024/a.jpg                       # path-style
curl https://photos.s3.example.com/2024/a.jpg                       # S3_VHOST_DOMAIN=s3.example.com 時
curl "https://s3.example.com/photos/2024/a.jpg?versionId=<commit>"  # 歷史版本
aws s3 cp --no-sign-request --endpoint-url https://s3.example.com s3://photos/2024/a.jpg .
```

* 只允許 GetObject、HeadObject、HeadBucket；ListObjects 需要勾選「允許列出」。寫入、子資源（`?acl` 等）一律 `403`。
* ref 可以是分支名稱或完整的 `refs/...`；省略時是 repo 的預設分支。
* 私有 repo 也可以列為公開 bucket：內容由 Worker 用該帳號的 token，或 bucket 的 deploy key／帳號私鑰讀取。帳號沒有設定時，只能讀 GitHub 上的公開 repo。
* 已簽章的請求照常依 access key 路由，不受影響；未列出的 bucket 對匿名請求回應 `403`。
* 回應同樣經過邊緣快取與 raw 下載，`CORS_ALLOW_ORIGIN` 也適用（瀏覽器可直接載入）。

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
* **ETag** 是 blob 的 git oid（40 個十六進位字元，例如 `git rev-parse main:path` 的結果），不是 MD5：
  不必另外計算，而且 multipart 完成後的回應與之後的 HEAD 一致。會檢查「ETag 等於 MD5」的 client 需要注意
  （S3 本身對 multipart、SSE-KMS 物件也不保證 ETag 是 MD5）。multipart 的 part ETag 是隨機值。
* git 樹狀結構無法同時存在 `a` 與 `a/b`、空路徑段（`a//b`）、`.`、`..`、`.git`；以 `/` 結尾的空「資料夾物件」視為 no-op。
* 不是經由本服務寫入的物件，第一次列表／HEAD 時要查大小：數量少（≤ `RAW_HEAD_MAX`）時用 raw 的 HEAD，
  否則下載 blob（之後就快取了）。
* 未完成的 multipart upload 不會自動過期（需要 Abort）。
* `UploadPartCopy`、物件鎖、生命週期等未實作（回傳 `501 NotImplemented`）。

## 設定

帳號與公開 bucket 在[管理後台](#管理後台)設定。下表是環境變數（`wrangler.toml` / Terraform 的 `settings`），
除了 `ADMIN*` 之外都能在後台覆蓋。

| 變數 | 預設 | 說明 |
| --- | --- | --- |
| `GIT_TRANSPORT` | `auto` | `auto`：能用 HTTPS 就用（見「傳輸方式」）；`ssh`：只用 SSH；`https`：只用 HTTPS |
| `GIT_HTTP_BASE` | `https://github.com`（`SSH_HOST` 是 GitHub 時） | git smart HTTP 的位址；`off` 關閉 |
| `RAW_BASE_URL` | `https://raw.githubusercontent.com`（同上） | 讀取檔案內容的位址；`off` 關閉 |
| `HTTP_REPO_TEMPLATE` | `REPO_PATH_TEMPLATE` 去掉 `.git` | HTTPS 與 raw 網址裡的 `owner/repo` |
| `RAW_HEAD_MAX` | `20` | 一個請求最多用幾個 raw HEAD 查大小，超過就從 git 讀 |
| `PACK_COMPRESSION` | `none` | `none`：push 時 blob 不壓縮（省 CPU）；`auto`：壓縮，但已壓縮的格式除外 |
| `RESTRICT_BUCKETS` | — | `1` 時每個帳號只能使用管理後台裡列出的自己的 Buckets（讀、寫、CopyObject 的來源都算）；否則該帳號 key 能存取的 repo 都能當 bucket |
| `GITHUB_API_BASE` | `https://api.github.com`（`SSH_HOST` 是 GitHub 時） | REST API 位址（需要帳號的 token）；`off` 關閉 |
| `API_BLOB_MIN_BYTES` | `1048576` | 至少這麼大的 blob 用 REST API 上傳；`off` 關閉 |
| `BENCH_ENDPOINT` | — | `1` 時提供 `GET /__bench`（見「量測 CPU」） |
| `SSH_HOST` / `SSH_PORT` / `SSH_USER` | `github.com` / `22` / `git` | 被封鎖 22 port 時可用 `ssh.github.com` / `443` |
| `SSH_HOST_FINGERPRINTS` | GitHub 公佈的三組 SHA256 指紋 | 逗號分隔；`*` 代表不驗證（不安全） |
| `SSH_POOL_SIZE` | `4` | 每個 repo 的 SSH 連線數上限 |
| `SSH_IDLE_SECS` | `50` | 閒置超過此秒數的連線會重建 |
| `SSH_KEEPALIVE_SECS` | `0` | 大於 0 時，Durable Object 以 alarm 每隔這麼久 ping 閒置的 SSH 連線（最近 10 分鐘有請求才會繼續），避免下一個請求重新握手；應小於 `SSH_IDLE_SECS`。會讓 Durable Object 保持喚醒 |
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
| `BLOB_META`（KV 綁定） | — | blob 大小的持久快取 |
| `ADMIN_SETUP_TOKEN`（secret） | — | 管理後台首次設定需要它；持有者可重設管理員帳密 |
| `ADMIN_ORIGINS` | `*` | 可以呼叫管理 API 的來源（逗號分隔） |
| `ADMIN_CONFIG_TTL_SECS` | `10` | Worker 沿用後台設定多久後重新載入 |

## 開發與測試

```sh
cargo test                          # 單元測試（含 AWS 官方 SigV4 測試向量）
tests/e2e/run.sh                    # 本機 sshd + 假的 GitHub HTTPS 端 + bare repos + wrangler dev（含 Durable Object）+ boto3
E2E_AWSCLI=1 tests/e2e/run.sh       # 另外測 AWS CLI（sync / cp / rm）
cargo run --example probe -- github.com 22 ~/.ssh/id_ed25519 owner/repo.git   # 原生 SSH + ls-refs 探測
```

端對端測試會在暫存目錄建立私有 `sshd`（127.0.0.1:2222）、測試金鑰與 bare repos，以及模擬 github.com HTTPS 端的
`fake_github.py`（127.0.0.1:8788；透過 `git http-backend` 提供 smart HTTP，並提供 raw 檔案、HEAD 與 Range；
bob 的 repo 是私有的，dave 只有 token），用真正的 workerd runtime 執行前端 Worker 與 Durable Object，
透過管理 API 設定帳號（`configure.py`），涵蓋功能（96 項，含傳輸方式、REST API 與公開 bucket，最後對每個 repo
跑 `git fsck --strict`）、併發與大物件、`efficiency.py` 的效能指標，以及管理 API 與每個 bucket 的 deploy key（`test_admin.py`）。

## 程式結構

```
src/ssh/            SSH client：KEX、AEAD 加密、公鑰驗證、多路 channel、pipelined exec
src/git/            pkt-line、protocol v2 fetch/ls-refs、receive-pack push、smart HTTP、串流 packfile 解析／寫入、tree 編輯與列表
src/service.rs      每個 repo 的服務：傳輸選擇（HTTPS / SSH）、連線池、raw 位址、head 追蹤、oid 快取、寫入合併（group commit）
src/github.rs       GitHub REST API：blob 上傳（串流 base64）、含大小的 tree 列表
src/bench.rs        GET /__bench 的 CPU 微基準測試
src/admin.rs        管理後台 API：管理員、登入工作階段、帳號（deploy key）、公開 bucket、覆蓋的設定
src/s3/             SigV4、XML、路由與各項 S3 操作
src/worker_entry.rs 前端 Worker（路由、公開 bucket、邊緣快取、raw 下載）與 Durable Object（SQLite multipart 暫存、keepalive alarm）
deploy/terraform/   Terraform 部署（Worker、Durable Object、KV、網域）
web/                管理後台：靜態網頁（無建置步驟），由 .github/workflows/pages.yml 部署
```
