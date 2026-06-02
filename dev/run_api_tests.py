#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ScamCompass 一鍵 API 連線實測（沿用 fetch_scams 抓取邏輯）。"""
import json, os, sys, time
from pathlib import Path

PROJ = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJ)); os.chdir(PROJ)
import fetch_scams as fs

for ln in (PROJ / ".env").read_text(encoding="utf-8").splitlines():
    ln = ln.strip()
    if ln and "=" in ln and not ln.startswith("#"):
        k, v = ln.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

results = []
def hdr(t): print("\n" + "=" * 64 + f"\n{t}\n" + "=" * 64)

def t_fetchscams(num, code):
    cfg = fs.SOURCES[code]
    hdr(f"{num}) {cfg['label']}  [整包 {cfg['prefer_format']} / data.gov.tw]")
    t0 = time.time()
    try:
        info = fs.resolve_resource(cfg["dataset_id"], cfg["prefer_format"])
        raw = fs.http_get_resilient(info["url"])
        items = fs.parse_records(raw, info["format"], cfg)
        dt = time.time() - t0
        print(f"  解析網址 OK（機關更新 {info.get('modified') or '未提供'}），{len(raw)} bytes / {dt:.1f}s")
        print(f"  有效網域約 {len(items)} 筆，樣本：")
        for d, c, r in items[:3]:
            print(f"    - {d}  {c or ''}")
        results.append((cfg['label'], "OK", f"{len(items)} 筆 / {dt:.1f}s"))
    except Exception as e:
        print(f"  X 失敗：{e}")
        results.append((cfg['label'], "FAIL", str(e)[:80]))

def t_165_invest():
    hdr("3) 165 假投資(博弈)網站  [整包 CSV，兩列 header]")
    t0 = time.time()
    try:
        info = fs.resolve_resource(160055, "CSV")
        raw = fs.http_get_resilient(info["url"])
        rows = [r for r in raw.decode("utf-8-sig", errors="replace").splitlines() if r.strip()]
        dt = time.time() - t0
        print(f"  總列數 {len(rows)}（含 2 標頭）→ 資料約 {len(rows)-2} 筆 / {dt:.1f}s")
        for r in rows[2:5]:
            print(f"    - {r[:80]}")
        results.append(("165 假投資(博弈)", "OK", f"~{len(rows)-2} 筆 / {dt:.1f}s"))
    except Exception as e:
        print(f"  X 失敗：{e}")
        results.append(("165 假投資(博弈)", "FAIL", str(e)[:80]))

def t_gcis():
    hdr("4) 商工登記公司基本資料  [OData API / 統編查詢]")
    tax = "22099131"
    url = ("https://data.gcis.nat.gov.tw/od/data/api/5F64D864-61CB-4D0D-8AD9-492047CC1EA6"
           f"?$format=json&$filter=Business_Accounting_NO eq {tax}&$skip=0&$top=5")
    t0 = time.time()
    try:
        raw = fs.http_get_resilient(url)
        data = json.loads(raw.decode("utf-8-sig", errors="replace"))
        dt = time.time() - t0
        if not data:
            print(f"  X 查無資料（統編 {tax}）")
            results.append(("商工登記 OData", "FAIL", "查無資料")); return
        c = data[0]
        print(f"  統編 {tax} -> {c.get('Company_Name')} / {c.get('Company_Status_Desc')} / {dt:.1f}s")
        results.append(("商工登記 OData", "OK", f"{c.get('Company_Name')} / {dt:.1f}s"))
    except Exception as e:
        print(f"  X 失敗：{e}")
        results.append(("商工登記 OData", "FAIL", str(e)[:80]))

def t_urlhaus():
    hdr("5) URLhaus (abuse.ch)  [整包 feed]")
    url = "https://urlhaus.abuse.ch/downloads/csv_recent/"
    t0 = time.time()
    try:
        raw = fs.http_get_resilient(url)
        rows = [r for r in raw.decode("utf-8", errors="replace").splitlines() if r and not r.startswith("#")]
        dt = time.time() - t0
        print(f"  下載 OK，資料列約 {len(rows)} 筆 / {dt:.1f}s")
        for r in rows[1:3]:
            print(f"    - {r[:80]}")
        results.append(("URLhaus", "OK", f"~{len(rows)} 筆 / {dt:.1f}s"))
    except Exception as e:
        msg = str(e)
        print(f"  X 失敗：{msg}")
        if any(x in msg for x in ("401", "403")):
            print("  -> 可能已需免費 Auth-Key：https://auth.abuse.ch/")
        results.append(("URLhaus", "FAIL", msg[:80]))

def t_gsb():
    hdr("6) Google Safe Browsing v4  [需 API 金鑰]")
    import urllib.request, urllib.error
    key = os.environ.get("GOOGLE_API_KEY", "").strip()
    if not key:
        print("  ! 略過：未設定 GOOGLE_API_KEY")
        results.append(("Google Safe Browsing", "SKIP", "未設定金鑰")); return
    print(f"  金鑰已載入：{key[:4]}...{key[-4:]}")
    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"
    payload = {"client": {"clientId": "scamcompass", "clientVersion": "0.1"},
        "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": "https://testsafebrowsing.appspot.com/s/malware.html"}]}}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            res = json.loads(r.read().decode())
        dt = time.time() - t0
        m = res.get("matches", [])
        if m:
            print(f"  OK 連線成功，測試網址判定為 {m[0].get('threatType')} / {dt:.1f}s")
            results.append(("Google Safe Browsing", "OK", f"偵測 {m[0].get('threatType')} / {dt:.1f}s"))
        else:
            print(f"  OK API 回應正常（測試網址未命中）/ {dt:.1f}s")
            results.append(("Google Safe Browsing", "OK", "回應正常(未命中)"))
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:120]
        print(f"  X HTTP {e.code}：{body}")
        results.append(("Google Safe Browsing", "FAIL", f"HTTP {e.code}: {body[:60]}"))
    except Exception as e:
        print(f"  X 失敗：{e}")
        results.append(("Google Safe Browsing", "FAIL", str(e)[:80]))

if __name__ == "__main__":
    t_fetchscams(1, "165_stop_resolution")
    t_fetchscams(2, "moda_twnic")
    t_165_invest()
    t_gcis()
    t_urlhaus()
    t_gsb()
    print("\n" + "#" * 64 + "\n# 測試總結\n" + "#" * 64)
    icon = {"OK": "v", "FAIL": "X", "SKIP": "!"}
    for name, st, note in results:
        print(f"  {icon.get(st,'?')} [{st:4}] {name:22} {note}")
    ok = sum(1 for _, s, _ in results if s == "OK")
    print(f"\n  通過 {ok}/{len(results)}（SKIP 不計入失敗）")
