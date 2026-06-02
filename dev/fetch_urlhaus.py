#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ScamCompass URLhaus ETL 腳本（MVP）
功能：抓取 abuse.ch URLhaus hostfile（可用於封鎖的 host 清單）→ upsert 寫入 SQLite。

★ 為什麼只用 hostfile
  abuse.ch 官方警告：Feeds 與 csv dump 是「情資/通報」用途，未過濾、含誤判，
  不該直接拿來當封鎖清單或 IOC。hostfile 只收「目前活躍 或 近 48 小時內」的
  惡意 host，且排除 Tranco 全球前 100 萬大網站，誤判率低 —— 這才是攔截該用的資料。
  本腳本因此只抓 hostfile（已移除 csv 明細路徑）。

★ Auth-Key（必填）
  abuse.ch 現在所有資料集都需要 Auth-Key，且採 v2 形式把金鑰放在 URL 路徑中：
      https://urlhaus-api.abuse.ch/v2/files/exports/<金鑰>/<檔名>
  請到 https://auth.abuse.ch/ 免費申請金鑰，填進專案根目錄 .env：
      URLHAUS_AUTH_KEY=你的金鑰
  金鑰只放後端 / 這支腳本，絕對不要進前端瀏覽器擴充套件。

★ 節流
  官方要求 dump 每 5 分鐘才更新一次。本腳本會檢查 fetch_log，距上次成功抓取
  未滿 5 分鐘就自動跳過（--force 可強制）。

用法：
  python fetch_urlhaus.py                      # 抓 hostfile → urlhaus_hostfile 表
  python fetch_urlhaus.py --target blacklist   # 併入既有 blacklist 表（擴充套件免改即可比對）
  python fetch_urlhaus.py --force              # 忽略 5 分鐘節流
  python fetch_urlhaus.py --self-test          # 離線：用內建樣本驗證解析與寫入
"""

import argparse
import hashlib
import os
import re
import sqlite3
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf-8-sig"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PROJ = Path(__file__).resolve().parent

# ---- 載入 .env（沿用專案既有慣例）----
_envf = PROJ / ".env"
if _envf.exists():
    for _ln in _envf.read_text(encoding="utf-8").splitlines():
        _ln = _ln.strip()
        if _ln and "=" in _ln and not _ln.startswith("#"):
            _k, _v = _ln.split("=", 1)
            os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

AUTH_KEY = os.environ.get("URLHAUS_AUTH_KEY", "").strip()

# hostfile 下載網址（abuse.ch v2 形式：Auth-Key 放在 URL 路徑中）。
# {key} 會在執行時以 .env 的 URLHAUS_AUTH_KEY 替換，同時也會帶 Auth-Key 標頭。
# ⚠ 預設檔名 hostfile.txt 為推測；請登入 https://auth.abuse.ch/ 後，從 API 頁
#   複製 hostfile 那一列的實際下載網址，若檔名/路徑不同，直接在 .env 覆寫：
#       URLHAUS_HOSTFILE_URL=（你帳號頁看到的實際網址，可保留 {key} 佔位）
HOSTFILE_URL = os.environ.get(
    "URLHAUS_HOSTFILE_URL",
    "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/hostfile.txt")
SOURCE = "urlhaus_hostfile"

REQUEST_TIMEOUT = 60
THROTTLE_SECONDS = 300
USER_AGENT = "ScamCompass-ETL/0.3 (+anti-fraud research)"

_HOSTISH_RE = re.compile(r"^[a-z0-9_.\-]+\.[a-z0-9\-]{2,}$", re.IGNORECASE)

SCHEMA = """
CREATE TABLE IF NOT EXISTS urlhaus_hostfile (
    host       TEXT PRIMARY KEY,
    source     TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS fetch_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, fetched_at TEXT NOT NULL,
    file_hash TEXT, row_count INTEGER, status TEXT, source_modified TEXT);
"""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def http_get(url, insecure=False):
    ctx = None
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    headers = {"User-Agent": USER_AGENT}
    if AUTH_KEY:
        headers["Auth-Key"] = AUTH_KEY
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT, context=ctx) as resp:
        return resp.read()


def http_get_resilient(url):
    try:
        return http_get(url)
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLError) or "CERTIFICATE_VERIFY" in str(e):
            print(f"  ⚠ TLS 憑證驗證失敗，改用不驗證連線重試：{url.split('/')[2]}")
            return http_get(url, insecure=True)
        raise


def parse_hostfile(raw_bytes):
    """解析 hosts 格式：略過 # 註解，每列取最後一個 token 當 host，去掉 localhost。"""
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    seen, out = set(), []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        host = ln.split()[-1].strip().lower().strip(".")
        if host in ("localhost", "localhost.localdomain") or not _HOSTISH_RE.match(host):
            continue
        if host not in seen:
            seen.add(host)
            out.append(host)
    return out


def init_db(conn):
    conn.executescript(SCHEMA)
    try:
        conn.execute("ALTER TABLE fetch_log ADD COLUMN source_modified TEXT")
    except sqlite3.OperationalError:
        pass
    conn.commit()


def last_ok(conn, source):
    row = conn.execute(
        "SELECT fetched_at, file_hash FROM fetch_log WHERE source=? AND status IN ('ok','unchanged') "
        "ORDER BY id DESC LIMIT 1", (source,)).fetchone()
    return (row[0], row[1]) if row else (None, None)


def throttled(fetched_at):
    if not fetched_at:
        return False
    try:
        last = datetime.fromisoformat(fetched_at)
    except ValueError:
        return False
    return datetime.now(timezone.utc) - last < timedelta(seconds=THROTTLE_SECONDS)


def upsert_hosts(conn, table, hosts):
    ts = now_iso()
    for h in hosts:
        if table == "blacklist":
            conn.execute(
                """INSERT INTO blacklist(domain,source,category,raw_value,first_seen,last_seen)
                   VALUES(?,?,?,?,?,?)
                   ON CONFLICT(domain) DO UPDATE SET last_seen=excluded.last_seen, source=excluded.source""",
                (h, SOURCE, "惡意程式", h, ts, ts))
        else:
            conn.execute(
                """INSERT INTO urlhaus_hostfile(host,source,first_seen,last_seen)
                   VALUES(?,?,?,?)
                   ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen, source=excluded.source""",
                (h, SOURCE, ts, ts))
    conn.commit()
    return len(hosts)


def log(conn, file_hash, row_count, status):
    conn.execute(
        "INSERT INTO fetch_log(source,fetched_at,file_hash,row_count,status,source_modified) "
        "VALUES(?,?,?,?,?,?)", (SOURCE, now_iso(), file_hash, row_count, status, None))
    conn.commit()


SAMPLE_HOSTFILE = b"""# abuse.ch URLhaus Host file (sample)
127.0.0.1\tlocalhost
127.0.0.1\tmal-download.example
127.0.0.1\tphish-kit.test
0.0.0.0 evil-payload.cc
"""


def run(target, db_path, force=False, self_test=False):
    target = target or "urlhaus_hostfile"

    if not self_test and not AUTH_KEY:
        print("✗ 未設定 URLHAUS_AUTH_KEY。請到 https://auth.abuse.ch/ 申請金鑰並填入 .env。")
        return 2

    conn = sqlite3.connect(db_path)
    init_db(conn)

    prev_at, prev_hash = last_ok(conn, SOURCE)
    if not self_test and not force and throttled(prev_at):
        print(f"  ⏳ 距上次成功抓取未滿 5 分鐘（{prev_at}），自動跳過。要強制請加 --force。")
        return 0

    if self_test:
        raw = SAMPLE_HOSTFILE
        print("[self-test] 使用內建 hostfile 樣本")
    else:
        url = HOSTFILE_URL.replace("{key}", AUTH_KEY)
        shown = url.replace(AUTH_KEY, "***") if AUTH_KEY else url
        print(f"抓取 hostfile：{shown}")
        try:
            raw = http_get_resilient(url)
        except Exception as e:
            log(conn, None, None, f"error:fetch:{e}")
            print(f"  ✗ 抓取失敗：{e}")
            return 1

    file_hash = hashlib.sha256(raw).hexdigest()
    if not self_test and file_hash == prev_hash:
        log(conn, file_hash, None, "unchanged")
        print("  = 檔案未變動，跳過寫入")
        return 0

    hosts = parse_hostfile(raw)
    n = upsert_hosts(conn, target, hosts)
    tbl = "blacklist" if target == "blacklist" else "urlhaus_hostfile"
    total = conn.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0]
    print(f"  ✓ 寫入/更新 {n} 個 host → {target} 表（該表共 {total} 筆）")

    log(conn, file_hash, n, "ok")
    return 0


def main():
    ap = argparse.ArgumentParser(description="ScamCompass URLhaus hostfile ETL")
    ap.add_argument("--target", choices=["urlhaus_hostfile", "blacklist"], default=None,
                    help="寫入目標表；blacklist=併入既有黑名單（擴充套件免改）")
    ap.add_argument("--db", default=str(PROJ / "scamcompass.db"), help="SQLite 路徑")
    ap.add_argument("--force", action="store_true", help="忽略 5 分鐘節流")
    ap.add_argument("--self-test", action="store_true", help="離線樣本測試")
    args = ap.parse_args()
    sys.exit(run(args.target, args.db, args.force, args.self_test))


if __name__ == "__main__":
    main()
