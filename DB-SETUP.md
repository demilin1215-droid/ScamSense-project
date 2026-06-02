# ScamSense 本地資料庫建置指南

給團隊成員：照著做，約 5 分鐘就能在自己電腦跑起一個跟大家一致的 PostgreSQL（含 pgvector）測試資料庫。

---

## 前置需求

1. 安裝 **Docker Desktop**（裝完打開，確認左下角鯨魚圖示是綠色 = 運行中）
2. 安裝 **Python 3.10+**
3. 用 git clone 取得專案

---

## 步驟一：啟動資料庫（一個指令）

在專案根目錄（有 `docker-compose.yml` 的地方）開終端機：

```bash
docker compose up -d
```

這會自動下載 pgvector 映像檔、啟動容器，並在**首次啟動時自動執行 `schema/` 裡的 SQL 建好 4 張表**。

> 確認成功：
> ```bash
> docker compose exec db psql -U postgres -d scamsense -c "\dt"
> ```
> 應看到 `blacklist`、`whitelist`、`cofacts_article`、`cofacts_reply` 四張表。

---

## 步驟二：設定連線環境變數

進到 `scripts/` 資料夾，把範本複製成 `.env`：

```bash
cd scripts
copy .env.example .env      # Windows
# cp .env.example .env       # Mac/Linux
```

本地測試的 `DATABASE_URL` 已經填好可直接用。`GOOGLE_API_KEY` 只有要跑 embedding / 查詢 API 時才需要，向自己的 Google AI Studio 申請後填入。

---

## 步驟三：安裝套件並灌資料

```bash
pip install -r ../requirements.txt
python fetch_cofacts.py
```

成功會印出「完成，共寫入 N 則訊息」。

---

## 常用指令

| 動作 | 指令 |
|---|---|
| 啟動 DB | `docker compose up -d` |
| 關閉 DB（資料保留） | `docker compose down` |
| 清空重建（連資料刪除） | `docker compose down -v` 再 `up -d` |
| 進資料庫下 SQL | `docker compose exec db psql -U postgres -d scamsense` |
| 查看資料表 | `docker compose exec db psql -U postgres -d scamsense -c "\dt"` |

---

## 疑難排解

| 錯誤訊息 | 原因與解法 |
|---|---|
| `vector type not found in the database` | pgvector 未啟用。用 compose 啟動會自動處理；若手動建的 DB 需先 `CREATE EXTENSION vector;` |
| `relation "cofacts_article" does not exist` | 表還沒建。`docker compose down -v` 後重新 `up -d` 讓它自動建表 |
| `port is already allocated` | 5432 埠被佔用。關掉本機其他 PostgreSQL，或改 `docker-compose.yml` 的埠對應 |
| 連線逾時 / connection refused | 確認 Docker Desktop 在運行、容器是 Up 狀態（`docker ps`） |

---

## 注意事項

- `.env` 含密碼/金鑰，**不會進版控**（已在 `.gitignore`）。每個人自己建一份。
- `docker-compose.yml` 的密碼 `test1234` 僅限本地測試，正式環境（如 GCP Cloud SQL）請另設強密碼。
- schema 只在**容器首次建立**時自動執行；改了 schema 要重跑，需 `docker compose down -v` 清掉資料重來。
