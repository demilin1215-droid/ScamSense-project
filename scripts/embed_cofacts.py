"""
embed_cofacts.py — 幫 Cofacts 訊息算 embedding（hello-world 精簡版）
----------------------------------------------------------------
做三件事：
  1. 讀出 cofacts_article 裡還沒有向量的訊息 (embedding IS NULL)
  2. 用 Gemini text-embedding-004 算向量（768 維，對齊 schema vector(768)）
  3. 把向量回填到該筆 article

需要套件：  pip install psycopg2-binary pgvector google-generativeai python-dotenv
環境變數(.env)：
  DATABASE_URL=postgresql://user:pwd@localhost:5432/scamcompass
  GOOGLE_API_KEY=你的金鑰
"""

import os
import psycopg2
import google.generativeai as genai
from pgvector.psycopg2 import register_vector
from dotenv import load_dotenv

load_dotenv()
DATABASE_URL = os.getenv("DATABASE_URL")
genai.configure(api_key=os.getenv("GOOGLE_API_KEY"))

EMBED_MODEL = "models/text-embedding-004"   # 768 維
BATCH = 50                                  # 一次處理幾筆，避免一口氣抓太多


def embed(text):
    """呼叫 Gemini，回傳一段文字的向量（list[float]，長度 768）。"""
    resp = genai.embed_content(
        model=EMBED_MODEL,
        content=text,
        task_type="retrieval_document",   # 文件入庫用這個任務類型
    )
    return resp["embedding"]


def main():
    conn = psycopg2.connect(DATABASE_URL)
    register_vector(conn)   # 註冊 pgvector 型別，才能直接寫 list 進 vector 欄位

    with conn.cursor() as cur:
        # 只挑還沒算過向量的訊息
        cur.execute(
            "SELECT id, text_excerpt FROM cofacts_article "
            "WHERE embedding IS NULL LIMIT %s",
            (BATCH,),
        )
        rows = cur.fetchall()

        for article_id, text in rows:
            vector = embed(text)            # 算向量
            cur.execute(                    # 回填
                "UPDATE cofacts_article SET embedding = %s, updated_at = now() "
                "WHERE id = %s",
                (vector, article_id),
            )
        conn.commit()

    print(f"完成，共回填 {len(rows)} 筆向量")
    conn.close()


# --- 補充：日後語意搜尋的查詢長這樣（pgvector cosine 距離，<=> 運算子）---
# SELECT id, dominant_verdict, source_url
# FROM cofacts_article
# ORDER BY embedding <=> %s   -- %s 放「使用者輸入文字」算出來的查詢向量
# LIMIT 5;


if __name__ == "__main__":
    main()
