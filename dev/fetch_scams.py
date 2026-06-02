#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ScamCompass 詐騙網域 ETL 腳本（MVP）
功能：定時抓取台灣官方開放資料 → 網域正規化 → 去重後寫入 SQLite。

支援來源：
  1. 165 遭停止解析涉詐網站            （CSV，警政署）
  2. 數位產業署 詐騙網域停止解析清單   （JSON，數產署）

用法：
  python fetch_scams.py                # 正式：抓取線上資料並寫入 scamcompass.db
  python fetch_scams.py --self-test    # 離線：用內建樣本驗證正規化與寫入邏輯
  python fetch_scams.py --export domains.txt   # 匯出比對用網域清單

設計備註：
  - 黑名單來源是「整包檔」，每次抓回整份再 upsert。
  - 用檔案 hash 判斷有無更新，沒變就跳過，避免重複處理。
  - 資料量小（數千~數萬筆），SQLite 單檔足夠；之後要量產再換引擎。
"""

import argparse
import csv
import hashlib
import io
import json
import re
import sqlite3
import ssl
import sys
import urllib.error
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# 資料來源設定
# ---------------------------------------------------------------------------
# 下載網址不寫死，改存「穩定的資料集編號 + 偏好格式」。
# 每次執行時先打 data.gov.tw metadata API 取得「當前」下載網址再抓，
# 機關若改版／換資源 ID 也不會壞。backup_url 為解析失敗時的後備。
SOURCES = {
    "165_stop_resolution": {
        "label": "165遭停止解析涉詐網站",
        "dataset_id": 176455,
        "prefer_format": "CSV",
        "domain_fields": ["網域"],
        "category_field": "網站性質",
        "backup_url": "https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/"
                      "29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/"
                      "8FD2294F-3D1F-41F0-B8CD-15535B81FE09/download",
    },
    "moda_twnic": {
        "label": "數產署詐騙網域停止解析清單",
        "dataset_id": 165027,
        "prefer_format": "JSON",
        # 數產署欄位：偽冒網址 / 網域名稱 …（腳本會自動辨識，這裡只是優先序）
        "domain_fields": ["網域名稱", "偽冒網址", "domain", "url", "URL"],
        "category_field": None,
        "backup_url": "https://www-api.moda.gov.tw/OpenData/Files/16352",
    },
}

DATAGOV_META_API = "https://data.gov.tw/api/v2/rest/dataset/{}"
REQUEST_TIMEOUT = 60
USER_AGENT = "ScamCompass-ETL/0.1 (+anti-fraud research)"

# ---------------------------------------------------------------------------
# 網域正規化（整條管線的成敗關鍵）
# ---------------------------------------------------------------------------
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^[a-z0-9.\-]+\.[a-z]{2,}$")


def normalize_domain(raw):
    """把任意網址/網域字串正規化成可比對的 host。
    回傳小寫 host（保留子網域），無法解析則回傳 None。"""
    if raw is None:
        return None
    s = str(raw).strip().lower()
    if not s:
        return None
    s = _SCHEME_RE.sub("", s)          # 去 http(s):// 等 scheme
    s = s.split("/")[0]                # 去路徑
    s = s.split("?")[0].split("#")[0]  # 去 query / fragment
    s = s.split("@")[-1]               # 去 userinfo
    s = s.split(":")[0]                # 去 port
    s = s.strip().strip(".")           # 去頭尾空白與點
    if s.startswith("www."):
        s = s[4:]
    if not _DOMAIN_RE.match(s):        # 基本格式驗證
        return None
    return s


def pick_domain(record, fields):
    """從一筆記錄中，依優先序挑出可正規化的網域；
    若指定欄位都失敗，再掃描所有值找出像網域的字串。"""
    for f in fields:
        if f in record:
            d = normalize_domain(record[f])
            if d:
                return d
    for v in record.values():          # 後備：掃描全部值
        d = normalize_domain(v)
        if d:
            return d
    return None


# ---------------------------------------------------------------------------
# 資料庫
# ---------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS blacklist (
    domain      TEXT PRIMARY KEY,   -- 正規化後的網域
    source      TEXT NOT NULL,      -- 來源代碼
    category    TEXT,               -- 案類（金融保險/電商/博弈…）
    raw_value   TEXT,               -- 原始字串備查
    first_seen  TEXT NOT NULL,      -- 首次收錄（UTC ISO）
    last_seen   TEXT NOT NULL       -- 最近一次仍在清單
);
CREATE INDEX IF NOT EXISTS idx_blacklist_source ON blacklist(source);

CREATE TABLE IF NOT EXISTS fetch_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source      TEXT NOT NULL,
    fetched_at  TEXT NOT NULL,      -- 抓取時間（UTC ISO）
    file_hash   TEXT,              -- 整包檔 SHA256，用來判斷有無更新
    row_count   INTEGER,           -- 該來源本次有效筆數
    status      TEXT,              -- ok / unchanged / error:...
    source_modified TEXT           -- 機關自報的資料更新時間（給前端顯示「資料更新於 X」）
);
"""


def init_db(conn):
    conn.executescript(SCHEMA)
    # 舊版 DB 遷移：補上 source_modified 欄位（已存在則略過）
    try:
        conn.execute("ALTER TABLE fetch_log ADD COLUMN source_modified TEXT")
    except sqlite3.OperationalError:
        pass
    conn.commit()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def last_hash(conn, source):
    row = conn.execute(
        "SELECT file_hash FROM fetch_log WHERE source=? AND status IN ('ok','unchanged') "
        "ORDER BY id DESC LIMIT 1", (source,)
    ).fetchone()
    return row[0] if row else None


def upsert_domains(conn, source, category_default, items):
    """items: list of (domain, category, raw_value)。回傳寫入/更新筆數。"""
    ts = now_iso()
    n = 0
    for domain, category, raw in items:
        conn.execute(
            """INSERT INTO blacklist(domain, source, category, raw_value, first_seen, last_seen)
               VALUES(?,?,?,?,?,?)
               ON CONFLICT(domain) DO UPDATE SET
                   last_seen=excluded.last_seen,
                   source=excluded.source,
                   category=COALESCE(excluded.category, blacklist.category)""",
            (domain, source, category or category_default, raw, ts, ts),
        )
        n += 1
    conn.commit()
    return n


# ---------------------------------------------------------------------------
# 抓取與解析
# ---------------------------------------------------------------------------
def http_get(url, insecure=False):
    """以標準庫抓取，避免額外相依。insecure=True 時略過 TLS 憑證驗證。"""
    import urllib.request
    ctx = None
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT, context=ctx) as resp:
        return resp.read()


def http_get_resilient(url):
    """先用正規 TLS 驗證；若遇政府網站憑證鏈不相容（CERTIFICATE_VERIFY_FAILED），
    退回「不驗證」重試一次並警告。僅適用公開政府資料的後端抓取。"""
    try:
        return http_get(url)
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", None)
        if isinstance(reason, ssl.SSLError) or "CERTIFICATE_VERIFY" in str(e):
            print(f"  ⚠ TLS 憑證驗證失敗，改用不驗證連線重試：{url.split('/')[2]}")
            return http_get(url, insecure=True)
        raise


def resolve_resource(dataset_id, prefer_format):
    """打 data.gov.tw metadata API，取得「當前」下載網址。
    回傳 {url, format, modified}。失敗則丟出例外，由呼叫端決定是否用後備。"""
    meta = http_get_resilient(DATAGOV_META_API.format(dataset_id))
    obj = json.loads(meta.decode("utf-8-sig", errors="replace"))
    if not obj.get("success"):
        raise RuntimeError("metadata API success=false")
    result = obj.get("result", {})
    dists = result.get("distribution", []) or []
    chosen = next(
        (d for d in dists if str(d.get("resourceFormat", "")).upper() == prefer_format.upper()),
        None,
    )
    if chosen is None and dists:           # 找不到偏好格式就退而求其次取第一個
        chosen = dists[0]
    if not chosen or not chosen.get("resourceDownloadUrl"):
        raise RuntimeError("metadata 無可用 distribution")
    return {
        "url": chosen["resourceDownloadUrl"],
        "format": str(chosen.get("resourceFormat", "")).upper(),
        "modified": result.get("modifiedDate", ""),
    }


def parse_xml(raw_bytes, cfg):
    """通用 XML 解析：把含有目標欄位的元素當成一筆記錄。"""
    import xml.etree.ElementTree as ET
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    root = ET.fromstring(text)
    fieldset = set(cfg["domain_fields"]) | ({cfg["category_field"]} if cfg["category_field"] else set())
    out = []
    for elem in root.iter():
        children = list(elem)
        if not children or not any(c.tag in fieldset for c in children):
            continue
        rec = {c.tag: (c.text or "") for c in children}
        domain = pick_domain(rec, cfg["domain_fields"])
        if not domain:
            continue
        cat = rec.get(cfg["category_field"]) if cfg["category_field"] else None
        raw = next((rec[f] for f in cfg["domain_fields"] if rec.get(f)), "")
        out.append((domain, cat, raw))
    return out


def parse_records(raw_bytes, fmt, cfg):
    """依實際格式選對應 parser；未知格式時依序嘗試 JSON→CSV。"""
    fmt = (fmt or "").upper()
    if fmt == "CSV":
        return parse_csv(raw_bytes, cfg)
    if fmt == "JSON":
        return parse_json(raw_bytes, cfg)
    if fmt == "XML":
        return parse_xml(raw_bytes, cfg)
    try:
        return parse_json(raw_bytes, cfg)
    except Exception:
        return parse_csv(raw_bytes, cfg)


def parse_csv(raw_bytes, cfg):
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    out = []
    for row in reader:
        domain = pick_domain(row, cfg["domain_fields"])
        if not domain:
            continue
        cat = row.get(cfg["category_field"]) if cfg["category_field"] else None
        raw = next((row[f] for f in cfg["domain_fields"] if row.get(f)), "")
        out.append((domain, cat, raw))
    return out


def parse_json(raw_bytes, cfg):
    data = json.loads(raw_bytes.decode("utf-8-sig", errors="replace"))
    # 開放資料常見包法：list 或 {"result":{"records":[...]}} 等，逐層找 list[dict]
    records = _find_record_list(data)
    out = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        domain = pick_domain(rec, cfg["domain_fields"])
        if not domain:
            continue
        raw = next((str(rec[f]) for f in cfg["domain_fields"] if rec.get(f)), "")
        out.append((domain, None, raw))
    return out


def _find_record_list(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("records", "result", "data", "items"):
            if key in data:
                found = _find_record_list(data[key])
                if found:
                    return found
        for v in data.values():         # 後備：往下找第一個 list
            found = _find_record_list(v)
            if found:
                return found
    return []


def fetch_source(conn, code, cfg, force=False):
    print(f"[{code}] 解析下載網址：{cfg['label']} ...")
    prefer = cfg.get("prefer_format", "CSV")
    modified = ""
    # 1) 先用 metadata API 動態解析「當前」下載網址；失敗則退回 backup_url
    try:
        info = resolve_resource(cfg["dataset_id"], prefer)
        url, fmt, modified = info["url"], info["format"], info["modified"]
        print(f"[{code}] 解析到 {fmt} 網址（機關更新於 {modified or '未提供'}）")
    except Exception as e:
        url = cfg.get("backup_url")
        fmt = prefer
        if not url:
            conn.execute("INSERT INTO fetch_log(source, fetched_at, status) VALUES(?,?,?)",
                         (code, now_iso(), f"error:resolve:{e}"))
            conn.commit()
            print(f"[{code}] 網址解析失敗且無後備：{e}")
            return 0
        print(f"[{code}] 網址解析失敗，改用後備網址：{e}")

    # 2) 抓取整包檔（政府憑證不相容時自動退回不驗證）
    try:
        raw = http_get_resilient(url)
    except Exception as e:
        conn.execute("INSERT INTO fetch_log(source, fetched_at, status, source_modified) "
                     "VALUES(?,?,?,?)", (code, now_iso(), f"error:fetch:{e}", modified))
        conn.commit()
        print(f"[{code}] 抓取失敗：{e}")
        return 0

    # 3) hash 比對，內容未變更就略過
    h = hashlib.sha256(raw).hexdigest()
    if not force and h == last_hash(conn, code):
        conn.execute(
            "INSERT INTO fetch_log(source, fetched_at, file_hash, row_count, status, source_modified) "
            "VALUES(?,?,?,?,?,?)", (code, now_iso(), h, 0, "unchanged", modified))
        conn.commit()
        print(f"[{code}] 內容未變更，略過。")
        return 0

    # 4) 依實際格式解析 → 去重 → 寫入
    items = parse_records(raw, fmt, cfg)
    dedup = {d: (d, c, r) for d, c, r in items}
    items = list(dedup.values())

    n = upsert_domains(conn, code, None, items)
    conn.execute(
        "INSERT INTO fetch_log(source, fetched_at, file_hash, row_count, status, source_modified) "
        "VALUES(?,?,?,?,?,?)", (code, now_iso(), h, n, "ok", modified))
    conn.commit()
    print(f"[{code}] 完成，有效網域 {n} 筆。")
    return n


# ---------------------------------------------------------------------------
# 自我測試（離線，不需網路）
# ---------------------------------------------------------------------------
def self_test(conn):
    print("== 自我測試：網域正規化 ==")
    cases = {
        "https://www.SaxoTader.top/path?a=1": "saxotader.top",
        "WWW.Example.COM": "example.com",
        "http://m.uialskbzapp.top:8080/login": "m.uialskbzapp.top",
        "bbhhshf.cc": "bbhhshf.cc",
        "user@phish.example.org/abc": "phish.example.org",
        "  notionalweo.com.  ": "notionalweo.com",
        "not a domain": None,
        "": None,
    }
    ok = True
    for raw, expect in cases.items():
        got = normalize_domain(raw)
        flag = "✓" if got == expect else "✗"
        if got != expect:
            ok = False
        print(f"  {flag} {raw!r:45} -> {got!r}  (預期 {expect!r})")

    print("== 自我測試：解析 + 寫入 ==")
    sample_csv = (
        "民國年月,網域,網站性質,法律依據,聲請單位\n"
        "11412,bbhhshf.cc,金融保險,詐欺犯罪危害防制條例,刑事警察局\n"
        "11412,https://www.saxotader.top,金融保險,詐欺犯罪危害防制條例,刑事警察局\n"
        "11412,bbhhshf.cc,金融保險,詐欺犯罪危害防制條例,刑事警察局\n"  # 重覆
    ).encode("utf-8")
    items = parse_csv(sample_csv, SOURCES["165_stop_resolution"])
    dedup = {d: (d, c, r) for d, c, r in items}
    upsert_domains(conn, "165_stop_resolution", None, list(dedup.values()))

    sample_json = json.dumps([
        {"編號": 1, "網域名稱": "phish-shop.example", "偽冒網址": "https://phish-shop.example/buy"},
        {"編號": 2, "偽冒網址": "http://Another-Scam.top/x"},
    ]).encode("utf-8")
    jitems = parse_json(sample_json, SOURCES["moda_twnic"])
    djson = {d: (d, c, r) for d, c, r in jitems}
    upsert_domains(conn, "moda_twnic", None, list(djson.values()))

    rows = conn.execute("SELECT domain, source, category FROM blacklist ORDER BY domain").fetchall()
    print(f"  DB 內共 {len(rows)} 筆（去重後）：")
    for r in rows:
        print(f"    - {r[0]:30} [{r[1]}] {r[2] or ''}")
    assert len(rows) == 4, "去重後應為 4 筆"
    print("  ✓ 寫入與去重正確")
    print("\n測試結果：", "全部通過 ✓" if ok else "有失敗項 ✗")
    return ok


def show_stats(conn, sample=10):
    """在終端機印出資料庫摘要：總筆數、各來源筆數、最近抓取狀態、樣本。"""
    total = conn.execute("SELECT COUNT(*) FROM blacklist").fetchone()[0]
    print(f"\n=== ScamCompass 黑名單摘要 ===")
    print(f"網域總筆數：{total}")

    print("\n各來源筆數：")
    for src, cnt in conn.execute(
            "SELECT source, COUNT(*) FROM blacklist GROUP BY source ORDER BY COUNT(*) DESC"):
        print(f"  - {src:24} {cnt:>7} 筆")

    print("\n各來源最近一次抓取：")
    rows = conn.execute("""
        SELECT f.source, f.fetched_at, f.status, f.row_count, f.source_modified
        FROM fetch_log f
        JOIN (SELECT source, MAX(id) mid FROM fetch_log GROUP BY source) m
          ON f.id = m.mid ORDER BY f.source""").fetchall()
    for src, at, status, rc, mod in rows:
        print(f"  - {src:24} {status:10} 抓取時間 {at}  機關更新 {mod or '未提供'}")

    print(f"\n樣本（前 {sample} 筆）：")
    for d, s, c, ls in conn.execute(
            "SELECT domain, source, category, last_seen FROM blacklist "
            "ORDER BY last_seen DESC LIMIT ?", (sample,)):
        print(f"  - {d:34} [{s}] {c or ''}")
    print()


def export_domains(conn, path):
    rows = conn.execute("SELECT domain FROM blacklist ORDER BY domain").fetchall()
    with open(path, "w", encoding="utf-8") as f:
        for (d,) in rows:
            f.write(d + "\n")
    print(f"已匯出 {len(rows)} 筆網域到 {path}")


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="ScamCompass 詐騙網域 ETL")
    ap.add_argument("--db", default="scamcompass.db", help="SQLite 檔路徑")
    ap.add_argument("--self-test", action="store_true", help="離線自我測試")
    ap.add_argument("--force", action="store_true", help="忽略 hash，強制重抓")
    ap.add_argument("--export", metavar="PATH", help="匯出比對用網域清單")
    ap.add_argument("--show", action="store_true", help="顯示資料庫摘要（不抓取）")
    args = ap.parse_args()

    conn = sqlite3.connect(args.db)
    init_db(conn)

    if args.self_test:
        ok = self_test(conn)
        conn.close()
        sys.exit(0 if ok else 1)

    if args.show:
        show_stats(conn)
        conn.close()
        return

    if args.export:
        export_domains(conn, args.export)
        conn.close()
        return

    total = 0
    for code, cfg in SOURCES.items():
        total += fetch_source(conn, code, cfg, force=args.force)
    grand = conn.execute("SELECT COUNT(*) FROM blacklist").fetchone()[0]
    print(f"\n本次新增/更新 {total} 筆；資料庫黑名單總計 {grand} 筆。")
    conn.close()


if __name__ == "__main__":
    main()
