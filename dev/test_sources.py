#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ScamCompass 來源連線測試（本地端用）
逐一嘗試拉取 6 個資料來源的「真實資料」，印出成功/失敗與樣本，但不寫入資料庫。

  1. 165 遭停止解析涉詐網站      （整包 CSV，沿用 fetch_scams 設定）
  2. 數產署 詐騙網域停止解析清單 （整包 JSON，沿用 fetch_scams 設定）
  3. 165 假投資(博弈)網站        （整包 CSV，注意兩列 header）
  4. 商工登記公司基本資料        （OData API，以統編查詢）
  5. URLhaus                     （整包 feed）
  6. Google Safe Browsing        （需 API 金鑰）

用法：
  python test_sources.py

說明：
  - 165（兩支）/ 數產署 / URLhaus：整包下載，免金鑰。
  - 商工登記：OData API，以統編逐筆查，免金鑰（示範查台積電）。
  - Google Safe Browsing：需自備 API 金鑰，設環境變數 GOOGLE_API_KEY 後才會實測；
    未設定則略過並提示如何申請。
  - 政府網站憑證較舊時，會自動退回不驗證連線（沿用 fetch_scams 的處理）。
"""

import json
import os
import sys

# 沿用 fetch_scams 內的抓取與解析工具（同資料夾）
import fetch_scams as fs


def line(title):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)


# ---------------------------------------------------------------------------
# 0) 直接沿用 fetch_scams.py 的來源設定（整包黑名單）
#    動態解析網址 → 抓取 → 用同一套 parser 解析，確保與正式管線一致。
# ---------------------------------------------------------------------------
def test_fetchscams_source(num, code):
    cfg = fs.SOURCES[code]
    line(f"{num}) {cfg['label']}  [整包 {cfg['prefer_format']}，來自 fetch_scams 設定]")
    try:
        info = fs.resolve_resource(cfg["dataset_id"], cfg["prefer_format"])
        print(f"  解析到 {info['format']} 網址（機關更新於 {info['modified'] or '未提供'}）")
        raw = fs.http_get_resilient(info["url"])
        items = fs.parse_records(raw, info["format"], cfg)
    except Exception as e:
        print(f"  ✗ 失敗：{e}")
        return (cfg["label"], False)

    print(f"  解析出有效網域約 {len(items)} 筆")
    print("  資料樣本（網域 / 案類）：")
    for d, c, r in items[:5]:
        print(f"    - {d:34} {c or ''}")
    print("  ✓ 成功拉到真實資料")
    return (cfg["label"], True)


# ---------------------------------------------------------------------------
# 1) 165 假投資(博弈)網站 —— 整包 CSV，注意「兩列 header」
# ---------------------------------------------------------------------------
def test_165_fake_invest():
    line("3) 165 假投資(博弈)網站  [整包 CSV]")
    try:
        info = fs.resolve_resource(160055, "CSV")
        print(f"  解析到 CSV 網址（機關更新於 {info['modified'] or '未提供'}）")
        raw = fs.http_get_resilient(info["url"])
    except Exception as e:
        print(f"  ✗ 失敗：{e}")
        return ("165 假投資", False)

    text = raw.decode("utf-8-sig", errors="replace")
    rows = [r for r in text.splitlines() if r.strip()]
    # 第 1 列是英文欄位碼、第 2 列是中文說明（假 header），真資料從第 3 列起
    print(f"  總列數：{len(rows)}（含 2 列標頭）→ 推估資料約 {len(rows) - 2} 筆")
    print(f"  標頭1：{rows[0]}")
    print(f"  標頭2：{rows[1]}  ← 這列要跳過")
    print("  資料樣本（網站名稱 / 網址）：")
    for r in rows[2:7]:
        cols = r.split(",")
        if len(cols) >= 2:
            print(f"    - {cols[0]:24} {cols[1]}")
    print("  ✓ 成功拉到真實資料")
    return ("165 假投資", True)


# ---------------------------------------------------------------------------
# 2) 商工登記公司基本資料 —— OData API，以統編查詢（示範台積電）
# ---------------------------------------------------------------------------
def test_gcis():
    line("4) 商工登記公司基本資料  [OData API，以統編查詢]")
    tax_id = "22099131"  # 台積電，僅作連線測試
    url = ("https://data.gcis.nat.gov.tw/od/data/api/"
           "5F64D864-61CB-4D0D-8AD9-492047CC1EA6"
           f"?$format=json&$filter=Business_Accounting_NO eq {tax_id}&$skip=0&$top=5")
    try:
        raw = fs.http_get_resilient(url)
        data = json.loads(raw.decode("utf-8-sig", errors="replace"))
    except Exception as e:
        print(f"  ✗ 失敗：{e}")
        return ("商工登記", False)

    if not data:
        print(f"  ✗ 查無資料（統編 {tax_id}）")
        return ("商工登記", False)

    c = data[0]
    print(f"  查詢統編：{tax_id}")
    print(f"    公司名稱：{c.get('Company_Name')}")
    print(f"    狀態：{c.get('Company_Status_Desc')}")
    print(f"    負責人：{c.get('Responsible_Name')}")
    print(f"    地址：{c.get('Company_Location')}")
    print(f"    最後核准異動（民國）：{c.get('Change_Of_Approval_Data')}")
    print("  ✓ 成功拉到真實資料（注意：日期為民國格式，需轉西元）")
    return ("商工登記", True)


# ---------------------------------------------------------------------------
# 3) URLhaus —— 社群版整包 feed，免金鑰
# ---------------------------------------------------------------------------
def test_urlhaus():
    line("5) URLhaus (abuse.ch)  [整包 feed]")
    url = "https://urlhaus.abuse.ch/downloads/csv_recent/"
    try:
        raw = fs.http_get_resilient(url)
    except Exception as e:
        msg = str(e)
        print(f"  ✗ 失敗：{msg}")
        if "401" in msg or "403" in msg or "auth" in msg.lower():
            print("  → 此 feed 可能已需免費 Auth-Key，請至 https://auth.abuse.ch/ 申請")
        return ("URLhaus", False)

    text = raw.decode("utf-8", errors="replace")
    data_rows = [r for r in text.splitlines() if r and not r.startswith("#")]
    print(f"  下載成功，資料列約 {len(data_rows)} 筆")
    print("  資料樣本：")
    for r in data_rows[1:4]:           # 第一列通常是欄位名
        print(f"    - {r[:90]}")
    print("  ✓ 成功拉到真實資料（注意：偏惡意程式網址、商用授權需確認）")
    return ("URLhaus", True)


# ---------------------------------------------------------------------------
# 4) Google Safe Browsing —— 需 API 金鑰
# ---------------------------------------------------------------------------
def test_gsb():
    line("6) Google Safe Browsing  [需 API 金鑰]")
    key = os.environ.get("GOOGLE_API_KEY", "").strip()
    if not key:
        print("  ⚠ 略過：未設定環境變數 GOOGLE_API_KEY")
        print("    申請步驟：Google Cloud Console → 啟用 Safe Browsing API → 建立 API 金鑰")
        print("    設定後重跑，例如（PowerShell）： $env:GOOGLE_API_KEY=\"你的金鑰\"")
        print("    提醒：免費版僅限非商業用途，商用需改用 Web Risk（付費）")
        return ("Google Safe Browsing", None)

    import urllib.request
    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"
    body = {
        "client": {"clientId": "scamcompass-test", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            # Google 官方提供的測試惡意網址
            "threatEntries": [{"url": "https://testsafebrowsing.appspot.com/s/malware.html"}],
        },
    }
    try:
        req = urllib.request.Request(
            url, data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": fs.USER_AGENT})
        with urllib.request.urlopen(req, timeout=fs.REQUEST_TIMEOUT) as resp:
            result = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"  ✗ 失敗：{e}")
        return ("Google Safe Browsing", False)

    matches = result.get("matches", [])
    print(f"  測試網址命中威脅數：{len(matches)}")
    if matches:
        print(f"    威脅型別：{matches[0].get('threatType')}")
    print("  ✓ API 金鑰可用、成功回傳（免費版僅限非商業）")
    return ("Google Safe Browsing", True)


def main():
    results = []
    # 1~2：fetch_scams 既有的兩個整包黑名單來源
    for num, code in ((1, "165_stop_resolution"), (2, "moda_twnic")):
        try:
            results.append(test_fetchscams_source(num, code))
        except Exception as e:
            print(f"  ✗ 未預期錯誤：{e}")
            results.append((code, False))
    # 3~6：另外四個來源
    for fn in (test_165_fake_invest, test_gcis, test_urlhaus, test_gsb):
        try:
            results.append(fn())
        except Exception as e:
            print(f"  ✗ 未預期錯誤：{e}")
            results.append((fn.__name__, False))

    line("總結")
    icon = {True: "✓ 可拉取", False: "✗ 失敗", None: "— 略過(待設定)"}
    for name, ok in results:
        print(f"  {icon[ok]:14} {name}")
    print()


if __name__ == "__main__":
    main()
