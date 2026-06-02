#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ScamCompass｜上線前 API 健檢清單
================================
一次檢查「黑名單資料源 + 核心引擎 API」是否可呼叫。
- 能免金鑰直接驗的：真的打一次，回報樣本。
- 需金鑰的：自 .env / 環境變數讀取；有就真打，沒有就標 SKIP 並提示要設哪個變數。
- 自架/本機元件（DoH、Web Push、Tesseract）：偵測本機是否就緒。

用法：
    cd ScamCompass
    python api_healthcheck.py

金鑰設定（.env 或環境變數，任一即可）：
    GOOGLE_API_KEY                 # Google 系列共用：GSB / Web Risk / Vision / Fact Check（各 API 須已在 GCP 啟用）
    WHOISXML_API_KEY               # WhoisXML
    PHISHTANK_APP_KEY              # PhishTank（選用）
    LINE_CHANNEL_ACCESS_TOKEN      # LINE Messaging API
    AZURE_VISION_KEY / AZURE_VISION_ENDPOINT  # Azure OCR（選用）
"""
import base64, json, os, ssl, sys, time, shutil
import urllib.request, urllib.error, urllib.parse
from pathlib import Path

PROJ = Path(__file__).resolve().parent
os.chdir(PROJ)

# ---- 載入 .env ----
envf = PROJ / ".env"
if envf.exists():
    for ln in envf.read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if ln and "=" in ln and not ln.startswith("#"):
            k, v = ln.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

def env(*names):
    for n in names:
        v = os.environ.get(n, "").strip()
        if v:
            return v
    return ""

GOOGLE_KEY   = env("GOOGLE_API_KEY")   # Google 系列（GSB / Web Risk / Vision / Fact Check）統一金鑰
WEBRISK_KEY  = GOOGLE_KEY
VISION_KEY   = GOOGLE_KEY
FACTCHECK_KEY= GOOGLE_KEY
WHOISXML_KEY = env("WHOISXML_API_KEY", "WHOIS_API_KEY")
PHISHTANK_KEY= env("PHISHTANK_APP_KEY")
LINE_TOKEN   = env("LINE_CHANNEL_ACCESS_TOKEN", "LINE_TOKEN")
AZURE_KEY    = env("AZURE_VISION_KEY")
AZURE_EP     = env("AZURE_VISION_ENDPOINT")

HEALTH = []  # (category, name, status, note)   status: OK / FAIL / SKIP / NA
ICON = {"OK": "v", "FAIL": "X", "SKIP": "!", "NA": "-"}

def rec(cat, name, status, note=""):
    HEALTH.append((cat, name, status, note))
    print(f"    {ICON.get(status,'?')} [{status:4}] {name:28} {note}")

def hdr(t):
    print("\n" + "=" * 70 + f"\n{t}\n" + "=" * 70)

UA = "ScamCompass-HealthCheck/1.0"

def http(url, method="GET", data=None, headers=None, timeout=20, insecure=False):
    """回傳 (status_code, body_bytes)。HTTPError 也回傳其 code/body，不丟例外。"""
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    ctx = None
    if insecure:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, f"連線失敗：{e}".encode("utf-8")

# ============================================================
# 一、黑名單／登記資料源（沿用 fetch_scams 的解析邏輯）
# ============================================================
def cat_sources():
    hdr("一、黑名單／登記資料源")
    try:
        import importlib, fetch_scams as fs
        importlib.reload(fs)
        ok = hasattr(fs, "http_get_resilient")
    except Exception as e:
        rec("資料源", "fetch_scams 匯入", "FAIL", f"無法匯入：{e}"); fs = None; ok = False
    if fs and ok:
        for code in ("165_stop_resolution", "moda_twnic"):
            cfg = fs.SOURCES[code]
            try:
                info = fs.resolve_resource(cfg["dataset_id"], cfg["prefer_format"])
                raw = fs.http_get_resilient(info["url"])
                items = fs.parse_records(raw, info["format"], cfg)
                rec("資料源", cfg["label"], "OK", f"{len(items)} 筆網域")
            except Exception as e:
                rec("資料源", cfg["label"], "FAIL", str(e)[:60])
    elif fs:
        rec("資料源", "fetch_scams", "FAIL", "缺 http_get_resilient（請刪 __pycache__ 重編）")

    # 165 假投資（直接打）
    try:
        if fs and ok:
            info = fs.resolve_resource(160055, "CSV")
            raw = fs.http_get_resilient(info["url"])
            rows = [r for r in raw.decode("utf-8-sig", "replace").splitlines() if r.strip()]
            rec("資料源", "165 假投資(博弈)", "OK", f"~{len(rows)-2} 筆")
    except Exception as e:
        rec("資料源", "165 假投資(博弈)", "FAIL", str(e)[:60])

    # 商工登記 OData
    try:
        url = ("https://data.gcis.nat.gov.tw/od/data/api/5F64D864-61CB-4D0D-8AD9-492047CC1EA6"
               "?$format=json&$filter=Business_Accounting_NO eq 22099131&$skip=0&$top=1")
        code, body = http(url)
        data = json.loads(body.decode("utf-8-sig", "replace")) if code == 200 else []
        if data:
            rec("資料源", "商工登記 OData", "OK", data[0].get("Company_Name", ""))
        else:
            rec("資料源", "商工登記 OData", "FAIL", f"HTTP {code}")
    except Exception as e:
        rec("資料源", "商工登記 OData", "FAIL", str(e)[:60])

    # URLhaus
    try:
        code, body = http("https://urlhaus.abuse.ch/downloads/csv_recent/", timeout=40)
        if code == 200:
            n = sum(1 for r in body.decode("utf-8", "replace").splitlines() if r and not r.startswith("#"))
            rec("資料源", "URLhaus feed", "OK", f"~{n} 列")
        else:
            rec("資料源", "URLhaus feed", "FAIL", f"HTTP {code}（可能需 Auth-Key）")
    except Exception as e:
        rec("資料源", "URLhaus feed", "FAIL", str(e)[:60])

# ============================================================
# 二、網址判定（資安情資 API）
# ============================================================
TEST_MAL = "https://testsafebrowsing.appspot.com/s/malware.html"

def cat_urlcheck():
    hdr("二、網址判定（資安情資）")
    # GSB v4
    if not GOOGLE_KEY:
        rec("網址", "Google Safe Browsing v4", "SKIP", "未設 GOOGLE_API_KEY")
    else:
        payload = {"client": {"clientId": "scamcompass", "clientVersion": "1.0"},
                   "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                                  "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                                  "threatEntries": [{"url": TEST_MAL}]}}
        code, body = http(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_KEY}",
                          "POST", json.dumps(payload).encode(), {"Content-Type": "application/json"})
        if code == 200:
            m = json.loads(body).get("matches", [])
            rec("網址", "Google Safe Browsing v4", "OK", f"偵測 {m[0]['threatType']}" if m else "回應正常(未命中)")
        else:
            rec("網址", "Google Safe Browsing v4", "FAIL", f"HTTP {code}: {body[:60].decode('utf-8','replace')}")
    # Web Risk
    if not WEBRISK_KEY:
        rec("網址", "Google Web Risk", "SKIP", "未設金鑰")
    else:
        url = (f"https://webrisk.googleapis.com/v1/uris:search?key={WEBRISK_KEY}"
               f"&threatTypes=MALWARE&uri={urllib.parse.quote(TEST_MAL)}")
        code, body = http(url)
        if code == 200:
            hit = "threat" in body.decode("utf-8", "replace")
            rec("網址", "Google Web Risk", "OK", "命中威脅" if hit else "回應正常")
        elif code == 403:
            rec("網址", "Google Web Risk", "FAIL", "HTTP 403：金鑰可能未啟用 Web Risk API")
        else:
            rec("網址", "Google Web Risk", "FAIL", f"HTTP {code}")
    # PhishTank
    try:
        data = urllib.parse.urlencode({"url": TEST_MAL, "format": "json",
                                       **({"app_key": PHISHTANK_KEY} if PHISHTANK_KEY else {})}).encode()
        code, body = http("https://checkurl.phishtank.com/checkurl/", "POST", data,
                          {"Content-Type": "application/x-www-form-urlencoded"})
        if code == 200:
            rec("網址", "PhishTank checkurl", "OK", "可呼叫" + ("" if PHISHTANK_KEY else "（未帶 app_key，有限額）"))
        elif code in (403, 509):
            rec("網址", "PhishTank checkurl", "SKIP", f"HTTP {code}：需申請 PHISHTANK_APP_KEY")
        else:
            rec("網址", "PhishTank checkurl", "FAIL", f"HTTP {code}")
    except Exception as e:
        rec("網址", "PhishTank checkurl", "FAIL", str(e)[:60])

# ============================================================
# 三、網域 Metadata（WHOIS）
# ============================================================
def cat_whois():
    hdr("三、網域 Metadata（WHOIS）")
    if WHOISXML_KEY:
        url = ("https://www.whoisxmlapi.com/whoisserver/WhoisService"
               f"?apiKey={WHOISXML_KEY}&domainName=google.com&outputFormat=JSON")
        code, body = http(url)
        if code == 200 and b"WhoisRecord" in body:
            rec("WHOIS", "WhoisXML API", "OK", "查詢成功")
        else:
            rec("WHOIS", "WhoisXML API", "FAIL", f"HTTP {code}")
    else:
        rec("WHOIS", "WhoisXML API", "SKIP", "未設 WHOISXML_API_KEY")
    # 本機 whois 套件 / port 43
    has_lib = False
    try:
        import whois  # python-whois
        has_lib = True
    except Exception:
        pass
    rec("WHOIS", "python-whois (port 43)", "OK" if has_lib else "SKIP",
        "已安裝（注意部分網路會擋 TCP/43）" if has_lib else "pip install python-whois")

# ============================================================
# 四、事實查核
# ============================================================
def cat_factcheck():
    hdr("四、事實查核")
    # Cofacts GraphQL（免金鑰，核心）
    try:
        q = {"query": "{ ListArticles(first:1){ edges { node { id } } } }"}
        code, body = http("https://api.cofacts.tw/graphql", "POST",
                          json.dumps(q).encode(), {"Content-Type": "application/json"})
        if code == 200 and b'"data"' in body:
            rec("事實查核", "Cofacts GraphQL", "OK", "免金鑰，查詢成功")
        else:
            rec("事實查核", "Cofacts GraphQL", "FAIL", f"HTTP {code}: {body[:50].decode('utf-8','replace')}")
    except Exception as e:
        rec("事實查核", "Cofacts GraphQL", "FAIL", str(e)[:60])
    # Google Fact Check Tools
    if FACTCHECK_KEY:
        url = ("https://factchecktools.googleapis.com/v1alpha1/claims:search"
               f"?query=%E8%A9%90%E9%A8%99&languageCode=zh-TW&key={FACTCHECK_KEY}")
        code, body = http(url)
        if code == 200:
            rec("事實查核", "Google Fact Check Tools", "OK", "回應正常")
        elif code == 403:
            rec("事實查核", "Google Fact Check Tools", "FAIL", "HTTP 403：金鑰未啟用此 API")
        else:
            rec("事實查核", "Google Fact Check Tools", "FAIL", f"HTTP {code}")
    else:
        rec("事實查核", "Google Fact Check Tools", "SKIP", "未設金鑰")

# ============================================================
# 五、OCR
# ============================================================
PNG_1x1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")

def cat_ocr():
    hdr("五、OCR（圖片轉文字）")
    # Google Cloud Vision
    if VISION_KEY:
        payload = {"requests": [{"image": {"content": base64.b64encode(PNG_1x1).decode()},
                                  "features": [{"type": "TEXT_DETECTION"}]}]}
        code, body = http(f"https://vision.googleapis.com/v1/images:annotate?key={VISION_KEY}",
                          "POST", json.dumps(payload).encode(), {"Content-Type": "application/json"})
        if code == 200:
            rec("OCR", "Google Cloud Vision", "OK", "可呼叫")
        elif code == 403:
            rec("OCR", "Google Cloud Vision", "FAIL", "HTTP 403：金鑰未啟用 Vision API")
        else:
            rec("OCR", "Google Cloud Vision", "FAIL", f"HTTP {code}")
    else:
        rec("OCR", "Google Cloud Vision", "SKIP", "未設金鑰")
    # Tesseract（本機）
    if shutil.which("tesseract"):
        rec("OCR", "Tesseract（本機）", "OK", "已安裝")
    else:
        rec("OCR", "Tesseract（本機）", "SKIP", "未安裝（開源免費，可離線）")
    # Azure
    if AZURE_KEY and AZURE_EP:
        url = AZURE_EP.rstrip("/") + "/vision/v3.2/read/analyze"
        code, body = http(url, "POST", json.dumps({"url": "https://example.com/x.png"}).encode(),
                          {"Content-Type": "application/json", "Ocp-Apim-Subscription-Key": AZURE_KEY})
        rec("OCR", "Azure AI Vision", "OK" if code in (200, 202, 400) else "FAIL", f"HTTP {code}")
    else:
        rec("OCR", "Azure AI Vision", "SKIP", "未設 AZURE_VISION_KEY/ENDPOINT")

# ============================================================
# 六、LINE Messaging API
# ============================================================
def cat_line():
    hdr("六、LINE Messaging API")
    if LINE_TOKEN:
        code, body = http("https://api.line.me/v2/bot/info", headers={"Authorization": f"Bearer {LINE_TOKEN}"})
        if code == 200:
            rec("LINE", "Messaging API /bot/info", "OK", json.loads(body).get("displayName", ""))
        elif code == 401:
            rec("LINE", "Messaging API /bot/info", "FAIL", "HTTP 401：Token 無效/過期")
        else:
            rec("LINE", "Messaging API /bot/info", "FAIL", f"HTTP {code}")
    else:
        rec("LINE", "Messaging API", "SKIP", "未設 LINE_CHANNEL_ACCESS_TOKEN")

# ============================================================
# 七、Pipeline：短網址還原（追 301/302）
# ============================================================
def cat_shorturl():
    hdr("七、短網址還原（追 301/302，免金鑰）")
    for host in ("https://bit.ly", "https://reurl.cc", "https://lin.ee"):
        try:
            code, _ = http(host, "HEAD", timeout=12)
            rec("短網址", host, "OK" if 0 < code < 500 else "FAIL", f"可達 (HTTP {code})" if 0 < code < 500 else "連線失敗")
        except Exception as e:
            rec("短網址", host, "FAIL", str(e)[:50])

# ============================================================
# 八、自架元件（非外部 API）
# ============================================================
def cat_selfhosted():
    hdr("八、自架元件（提醒，非外部 API）")
    rec("自架", "DoH (AdGuard/CoreDNS)", "NA", "自架 DNS，需另行部署測試")
    rec("自架", "Web Push (VAPID)", "NA", "自架推播，需 VAPID 金鑰對與前端 SW")
    rec("自架", "反向代理 (Nginx/Certbot)", "NA", "自架警告頁伺服器")

# ============================================================
if __name__ == "__main__":
    print("ScamCompass 上線前 API 健檢  |  " + time.strftime("%Y-%m-%d %H:%M"))
    cat_sources()
    cat_urlcheck()
    cat_whois()
    cat_factcheck()
    cat_ocr()
    cat_line()
    cat_shorturl()
    cat_selfhosted()

    # ---- 總結 ----
    print("\n" + "#" * 70 + "\n# 健檢總結\n" + "#" * 70)
    from collections import Counter
    c = Counter(s for _, _, s, _ in HEALTH)
    print(f"  OK={c['OK']}  FAIL={c['FAIL']}  SKIP(待金鑰)={c['SKIP']}  NA(自架)={c['NA']}")
    skips = [n for _, n, s, _ in HEALTH if s == "SKIP"]
    if skips:
        print("\n  需要補金鑰才能測：")
        for n in skips:
            print(f"    - {n}")
    fails = [(n, note) for _, n, s, note in HEALTH if s == "FAIL"]
    if fails:
        print("\n  失敗項目（需處理）：")
        for n, note in fails:
            print(f"    - {n}: {note}")
