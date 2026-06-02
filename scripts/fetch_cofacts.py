"""
fetch_cofacts.py — Cofacts 抓取腳本（hello-world 精簡版）
----------------------------------------------------------------
做三件事：
  1. 用 GraphQL 抓「已有查核回應」的訊息 (replyCount >= 1)
  2. 用保守規則算 dominant_verdict（任一筆 RUMOR → 整則 RUMOR，防詐優先）
  3. 寫進 cofacts_article 與 cofacts_reply 兩張表

需要套件：  pip install requests psycopg2-binary pgvector python-dotenv
環境變數(.env)：DATABASE_URL=postgresql://user:pwd@localhost:5432/scamsense
"""

import os
import hashlib
import requests
import psycopg2
from pgvector.psycopg2 import register_vector
from dotenv import load_dotenv

load_dotenv()
COFACTS_API = "https://api.cofacts.tw/graphql"   # Cofacts 公開端點（免金鑰）
DATABASE_URL = os.getenv("DATABASE_URL")

# --- 1. GraphQL 查詢：只抓有查核回應的訊息（第一頁 30 筆）---------------
QUERY = """
{
  ListArticles(
    filter: { replyCount: { GTE: 1 } }
    orderBy: [{ createdAt: DESC }]
    first: 30
  ) {
    edges {
      node {
        id
        text
        createdAt
        articleReplies(status: NORMAL) {
          reply { id type text reference createdAt }
        }
      }
    }
  }
}
"""


def fetch_articles():
    """呼叫 Cofacts API，回傳 article 清單。"""
    resp = requests.post(COFACTS_API, json={"query": QUERY}, timeout=30)
    resp.raise_for_status()
    edges = resp.json()["data"]["ListArticles"]["edges"]
    return [e["node"] for e in edges]


# --- 2. 彙整規則：算出整則訊息的 dominant_verdict -----------------------
def decide_verdict(replies):
    """保守規則：只要任一筆是 RUMOR 就標 RUMOR，否則取第一筆。"""
    types = [r["reply"]["type"] for r in replies]
    if "RUMOR" in types:
        return "RUMOR"
    return types[0]   # 沒有 RUMOR 就用第一筆的結論


# --- 3. 寫入資料庫 -----------------------------------------------------
def save(conn, article):
    replies = article["articleReplies"]
    text = article["text"] or ""
    text_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    verdict = decide_verdict(replies)
    source_url = f"https://cofacts.tw/article/{article['id']}"

    with conn.cursor() as cur:
        # 寫入 article（embedding 先留 NULL，之後另一支腳本補）
        # ON CONFLICT：同一 cofacts_id 已存在就更新，達成「去重 + 更新」
        cur.execute(
            """
            INSERT INTO cofacts_article
                (cofacts_id, text_excerpt, text_hash, dominant_verdict,
                 reply_count, source_url, cofacts_created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (cofacts_id) DO UPDATE SET
                dominant_verdict = EXCLUDED.dominant_verdict,
                reply_count      = EXCLUDED.reply_count,
                updated_at       = now()
            RETURNING id
            """,
            (article["id"], text, text_hash, verdict,
             len(replies), source_url, article["createdAt"]),
        )
        article_id = cur.fetchone()[0]

        # 寫入每一筆 reply（完整保真，不壓縮）
        for r in replies:
            rep = r["reply"]
            cur.execute(
                """
                INSERT INTO cofacts_reply
                    (article_id, cofacts_reply_id, reply_type,
                     reply_text, reference_url, reply_created_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (cofacts_reply_id) DO NOTHING
                """,
                (article_id, rep["id"], rep["type"],
                 rep["text"], rep["reference"], rep["createdAt"]),
            )
    conn.commit()


def main():
    conn = psycopg2.connect(DATABASE_URL)
    register_vector(conn)   # 註冊 pgvector 型別（未來寫 embedding 才用得到）
    articles = fetch_articles()
    for a in articles:
        save(conn, a)
    print(f"完成，共寫入 {len(articles)} 則訊息")
    conn.close()


if __name__ == "__main__":
    main()
