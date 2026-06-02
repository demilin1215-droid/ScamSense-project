# ScamCompass 資料管線（MVP）

「定時抓取 → 正規化 → 比對」最小資料管線的第一段：建立資料庫並定時抓取官方詐騙網域。

## 檔案

| 檔案 | 用途 |
|---|---|
| `fetch_scams.py` | ETL 主程式：抓取 → 網域正規化 → 寫入 SQLite（僅用 Python 標準庫，零相依） |
| `scamcompass.db` | SQLite 資料庫（首次執行自動建立） |
| `.github/workflows/fetch-scams.yml` | GitHub Actions 排程，每 6 小時自動抓取 |

## 資料來源

| 代碼 | 來源 | 穩定編號 | 格式 |
|---|---|---|---|
| `165_stop_resolution` | 165 遭停止解析涉詐網站（警政署） | 176455 | CSV |
| `moda_twnic` | 數產署 詐騙網域停止解析清單 | 165027 | JSON |

### 下載網址為動態解析（韌性設計）

腳本**不寫死**下載網址，只存「資料集編號 + 偏好格式」。每次執行會先呼叫 data.gov.tw
metadata API（`/api/v2/rest/dataset/{編號}`）取得**當前**下載網址再抓檔——機關若改版或更換
資源 ID，管線會自動跟上，不會無聲壞掉。解析失敗時改用 `backup_url` 後備網址。
同時會把機關自報的 `modifiedDate` 存入 `fetch_log.source_modified`，供前端顯示「資料更新於 X」。

## 快速開始

```bash
# 1. 離線自我測試（驗證正規化與寫入邏輯，不需網路）
python fetch_scams.py --self-test

# 2. 正式抓取線上資料並寫入 scamcompass.db
python fetch_scams.py

# 3. 匯出比對用網域清單（供擴充套件下載）
python fetch_scams.py --export domains.txt

# 4. 忽略 hash、強制重抓
python fetch_scams.py --force
```

## 資料表

**blacklist**（黑名單主表）

| 欄位 | 說明 |
|---|---|
| `domain` | 正規化後網域（主鍵） |
| `source` | 來源代碼 |
| `category` | 案類（金融保險／電商／博弈…） |
| `raw_value` | 原始字串備查 |
| `first_seen` / `last_seen` | 首次收錄／最近仍在清單（UTC） |

**fetch_log**（抓取紀錄）：記錄每次抓取時間、檔案 hash、筆數、狀態。
`file_hash` 用來判斷整包檔有無更新——沒變就標 `unchanged` 並略過，避免重複處理。

## 排程方式

**方案 A — GitHub Actions（推薦，免費免顧機器）**
把專案推上 GitHub，`.github/workflows/fetch-scams.yml` 會自動每 6 小時跑一次，並把更新後的 `scamcompass.db` 與 `domains.txt` commit 回 repo。擴充套件直接抓 raw 檔即可。

**方案 B — 本機排程（開發用）**

- Windows 工作排程器：動作設為 `python C:\...\ScamCompass\fetch_scams.py`，觸發程序設為每 6 小時。
- Linux / macOS cron：
  ```
  0 */6 * * * cd /path/to/ScamCompass && /usr/bin/python3 fetch_scams.py
  ```

## 下一步

1. 把 `domains.txt`（或 Bloom filter）託管到 CDN／物件儲存。
2. 擴充套件每日背景下載該檔，於瀏覽器本地比對（微秒級、保護隱私）。
3. 視需要再接 URLhaus、商工登記（白名單）等來源。
