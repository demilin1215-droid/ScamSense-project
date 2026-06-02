"""
app.py — 詐騙訊息查詢 API（FastAPI hello-world 精簡版）
----------------------------------------------------------------
端點：POST /check
  輸入：{"text": "使用者選取或貼上的訊息"}
  流程：算 query 向量 → pgvector 找最相似的已查核訊息 → 回 JSON
  輸出：是否命中、相似度、查核結論、回連 Cofacts 連結

需要套件：  pip install fastapi uvicorn psycopg2-binary pgvector google-generativeai python-dotenv
啟動：       uvicorn app:app --reload
環境變數(.env)：DATABASE_URL、GOOGLE_API_KEY
"""

import os
import psycopg2
import google.generativeai as genai
from pgvector.psycopg2 import register_vector
from fastapi import FastAPI
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()
genai.configure(api_key=os.getenv("GOOGLE_API_KEY"))
EMBED_MODEL = "models/text-embedding-004"
SIM_THRESHOLD = 0.75    # 相似度低於此值視為「沒命中」，避免亂報

app = FastAPI()


class CheckRequest(BaseModel):
    text: str           # 使用者要查的訊息


def embed_query(text):
    """算「查詢用」向量（注意 task_type 用 retrieval_query，和入庫時不同）。"""
    resp = genai.embed_content(
        model=EMBED_MODEL,
        content=text,
        task_type="retrieval_query",
    )
    return resp["embedding"]


@app.post("/check")
def check(req: CheckRequest):
    query_vec = embed_query(req.text)

    conn = psycopg2.connect(os.getenv("DATABASE_URL"))
    register_vector(conn)
    with conn.cursor() as cur:
        # <=> 是 pgvector 的 cosine 距離（0~2，越小越像）
        # 相似度 = 1 - 距離；取最相似的 1 筆
        cur.execute(
            """
            SELECT dominant_verdict, source_url, 1 - (embedding <=> %s) AS similarity
            FROM cofacts_article
            WHERE embedding IS NOT NULL
            ORDER BY embedding <=> %s
            LIMIT 1
            """,
            (query_vec, query_vec),
        )
        row = cur.fetchone()
    conn.close()

    # 沒資料、或相似度太低 → 視為未命中（交給後面 LLM 流程處理）
    if row is None or row[2] < SIM_THRESHOLD:
        return {"hit": False}

    verdict, source_url, similarity = row
    return {
        "hit": True,
        "verdict": verdict,                 # RUMOR / NOT_RUMOR / OPINIONATED / NOT_ARTICLE
        "similarity": round(similarity, 3), # 相似度，方便前端顯示
        "source_url": source_url,           # 回連 Cofacts 原文（合規）
    }
