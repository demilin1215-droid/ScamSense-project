-- ============================================================
-- ScamSense 核心資料表 Schema (PostgreSQL + pgvector)
-- 版本 v0.1 · 2026/06/02
-- 涵蓋三張核心表：黑名單 blacklist、白名單 whitelist、Cofacts 訊息 cofacts_message
-- 設計原則：精確比對走關聯式索引；語意相似走 pgvector
-- ============================================================

-- 啟用 pgvector 擴充（語意搜尋用）
CREATE EXTENSION IF NOT EXISTS vector;
-- 啟用 pg_trgm（網域/字串模糊比對輔助，非必要可移除）
CREATE EXTENSION IF NOT EXISTS pg_trgm;


-- ============================================================
-- 表一：黑名單 blacklist
-- 來源：165 涉詐網站、165 假投資、數產署停止解析、URLhaus、PhishTank
-- 用途：即時精確比對（網域 / 電話），查詢漏斗第④層，要快、要強一致
-- ============================================================
CREATE TABLE blacklist (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, -- 內部主鍵
    -- 比對主體：網域或電話擇一，用 entity_type 區分
    entity_type     VARCHAR(16)  NOT NULL,          -- 'domain' | 'phone'
    entity_value    VARCHAR(255) NOT NULL,          -- 已正規化的值（domain 轉小寫去 www；phone 轉 E.164 或純數字）
    -- 來源與分類
    source          VARCHAR(64)  NOT NULL,          -- '165_phishing' | '165_investment' | 'moda' | 'urlhaus' | ...
    scam_category   VARCHAR(64),                    -- 詐騙類型標籤（假投資 / 釣魚 / 仿冒品牌...）
    -- 風險權重：165 官方命中權重最高（規劃文件：165 命中直接 +60）
    risk_weight     SMALLINT     NOT NULL DEFAULT 60,
    -- 來源原始資訊（保留可追溯、合規註明來源用）
    source_url      TEXT,                           -- 原始公告/檔案連結
    legal_basis     VARCHAR(255),                   -- 法律依據（165 CSV 有此欄）
    -- 時間軸
    reported_at     DATE,                           -- 來源標示的通報/統計日（民國年已轉西元）
    first_seen_at   TIMESTAMPTZ  NOT NULL DEFAULT now(), -- 我們第一次抓到的時間
    last_seen_at    TIMESTAMPTZ  NOT NULL DEFAULT now(), -- 最近一次仍在來源清單中（用於判斷是否已下架）
    is_active       BOOLEAN      NOT NULL DEFAULT true,   -- 來源已移除時設 false，不硬刪（保留歷史）
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),

    -- 同一來源同一值不重複（ETL 去重的關鍵）
    CONSTRAINT uq_blacklist_source_entity UNIQUE (source, entity_type, entity_value),
    CONSTRAINT ck_blacklist_entity_type CHECK (entity_type IN ('domain', 'phone'))
);

-- 即時比對的核心索引：用 (entity_type, entity_value) 精確查
CREATE INDEX idx_blacklist_lookup ON blacklist (entity_type, entity_value) WHERE is_active;
-- 子網域/模糊查詢輔助（規劃文件提醒：政府只給網域，子網域比對要留意）
CREATE INDEX idx_blacklist_value_trgm ON blacklist USING gin (entity_value gin_trgm_ops);


-- ============================================================
-- 表二：白名單 whitelist
-- 來源：系統預設 300+、用戶手動加、警示頁加、守護者代加
-- 用途：分析前優先比對，命中則略過 AI；強度分級 + 生命週期
-- 注意：信任單位永遠是「網域」不是頁面（避免合法網域+詐騙子頁鑽漏洞）
-- ============================================================
CREATE TABLE whitelist (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- 比對主體
    entity_type     VARCHAR(16)  NOT NULL,          -- 'domain' | 'phone' | 'line_oa'
    entity_value    VARCHAR(255) NOT NULL,          -- 已正規化的值
    -- 歸屬：系統預設無 owner；個人/守護圈白名單跟著帳號或家庭走
    owner_user_id   BIGINT,                         -- 個人白名單擁有者（FK -> users.id，預設清單為 NULL）
    family_id       BIGINT,                         -- 守護圈共享白名單（FK -> family.id）
    added_via       VARCHAR(32)  NOT NULL,          -- 'system_default' | 'warning_page' | 'settings' | 'guardian'
    -- 強度分級（規劃文件三層）
    trust_level     VARCHAR(24)  NOT NULL DEFAULT 'silent', -- 'full_trust' | 'downgrade' | 'silent'
    -- 加入時留存的決策脈絡（規劃文件：要記得為何而加）
    risk_score_at_add SMALLINT,                     -- 加入當下的風險分數
    add_reason      TEXT,                           -- 加入原因
    -- 生命週期
    expires_at      TIMESTAMPTZ,                    -- 到期時間（預設清單為 NULL=永久；手動90天/守護者180天/警示頁30天）
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),

    -- 同一歸屬下同一值不重複（owner 或 family 視為歸屬鍵）
    CONSTRAINT uq_whitelist_owner_entity UNIQUE (owner_user_id, family_id, entity_type, entity_value),
    CONSTRAINT ck_whitelist_entity_type CHECK (entity_type IN ('domain', 'phone', 'line_oa')),
    CONSTRAINT ck_whitelist_trust CHECK (trust_level IN ('full_trust', 'downgrade', 'silent'))
);

-- 比對索引：分析時用 (entity_type, entity_value) 查是否命中白名單
CREATE INDEX idx_whitelist_lookup ON whitelist (entity_type, entity_value);
-- LifeCycleScheduler 每日掃到期項目用
CREATE INDEX idx_whitelist_expires ON whitelist (expires_at) WHERE expires_at IS NOT NULL;


-- ============================================================
-- 表三-A：Cofacts 訊息本體 cofacts_article（一則訊息一筆）
-- 來源：Cofacts GraphQL
-- ★ 重要：只儲存「已有查核回應」的訊息(replyCount >= 1 且有有效 ArticleReply)；
--   沒人回應(無查核結論)的 article 一律不撈、不存。
-- 用途：查詢漏斗第③層 — 文字進來先做語意相似比對，命中已查核訊息就不丟 LLM
-- 設計：正規化儲存(article 1 : N reply) + 反正規化一個 dominant_verdict 供快速比對
-- ============================================================
CREATE TABLE cofacts_article (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cofacts_id      VARCHAR(64)  NOT NULL UNIQUE,   -- Cofacts article 原始 ID（去重 + 回連原文用）
    -- 訊息內容（合規：不對外重發全文，僅內部比對用；對外只顯示結論 + 連結）
    text_excerpt    TEXT         NOT NULL,          -- 訊息文字（內部語意比對用）
    text_hash       CHAR(64)     NOT NULL,          -- SHA-256，精確去重與快取比對用
    -- ★ 反正規化彙整欄：ETL 時依「保守規則」(任一筆 RUMOR → RUMOR) 預先算好，供漏斗快速讀取
    dominant_verdict VARCHAR(24) NOT NULL,          -- 'RUMOR' | 'NOT_RUMOR' | 'OPINIONATED' | 'NOT_ARTICLE'
    reply_count     SMALLINT     NOT NULL,          -- 查核回應數（撈取條件 >= 1）
    source_url      TEXT         NOT NULL,          -- 回連 Cofacts 原文（CC BY-SA 4.0 合規做法）
    -- 語意搜尋向量（embedding 維度依模型調整，範例用 768，如 Gemini text-embedding）
    embedding       vector(768),
    -- 時間軸
    cofacts_created_at TIMESTAMPTZ,                 -- Cofacts 上的建立時間
    fetched_at      TIMESTAMPTZ  NOT NULL DEFAULT now(), -- 我們抓取的時間
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),

    -- ★ 雙重保險：DB 層也擋掉沒有查核回應的資料
    CONSTRAINT ck_cofacts_has_reply CHECK (reply_count >= 1),
    CONSTRAINT ck_cofacts_dominant_verdict CHECK (dominant_verdict IN ('RUMOR','NOT_RUMOR','OPINIONATED','NOT_ARTICLE'))
);

-- 語意相似查詢索引（HNSW，cosine 距離；資料量大時比 IVFFlat 查詢更穩）
CREATE INDEX idx_cofacts_embedding ON cofacts_article
    USING hnsw (embedding vector_cosine_ops);
-- 精確去重/快取比對
CREATE INDEX idx_cofacts_text_hash ON cofacts_article (text_hash);


-- ============================================================
-- 表三-B：Cofacts 查核回應 cofacts_reply（一則訊息對多筆，完整保真）
-- 每筆 reply 保留自己的查核類型、理由、引用來源，不做有損壓縮。
-- dominant_verdict 由這張表彙整算出；改判定規則只要重算，不動原始資料。
-- ============================================================
CREATE TABLE cofacts_reply (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    article_id      BIGINT       NOT NULL REFERENCES cofacts_article(id) ON DELETE CASCADE,
    cofacts_reply_id VARCHAR(64) NOT NULL UNIQUE,   -- Cofacts reply 原始 ID（去重用）
    reply_type      VARCHAR(24)  NOT NULL,          -- 單筆查核類型：'RUMOR' | 'NOT_RUMOR' | 'OPINIONATED' | 'NOT_ARTICLE'
    reply_text      TEXT,                            -- 查核理由（顯示給用戶看「為什麼」）
    reference_url   TEXT,                            -- 該筆查核引用的來源連結
    reply_created_at TIMESTAMPTZ,                   -- Cofacts 上該回應的建立時間
    fetched_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT ck_cofacts_reply_type CHECK (reply_type IN ('RUMOR','NOT_RUMOR','OPINIONATED','NOT_ARTICLE'))
);

-- 由 article 反查其所有 reply（顯示細節、重算 dominant_verdict 用）
CREATE INDEX idx_cofacts_reply_article ON cofacts_reply (article_id);


-- ============================================================
-- 共用：updated_at 自動更新觸發器
-- ============================================================
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_blacklist_updated   BEFORE UPDATE ON blacklist
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_whitelist_updated   BEFORE UPDATE ON whitelist
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_cofacts_updated     BEFORE UPDATE ON cofacts_article
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
