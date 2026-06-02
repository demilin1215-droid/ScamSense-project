#!/usr/bin/env bash
# Cofacts GraphQL API 連線驗證腳本
# 用法：bash cofacts-api-test.sh
# 查詢類操作不需 API key

ENDPOINT="https://api.cofacts.tw/graphql"

echo "=== 1) 連線測試（__typename）==="
curl -s -X POST "$ENDPOINT" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __typename }"}'
echo -e "\n"

echo "=== 2) 取最新且已有查核回覆的訊息 2 筆 ==="
curl -s -X POST "$ENDPOINT" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "query($f:ListArticleFilter,$o:[ListArticleOrderBy]){ ListArticles(filter:$f, orderBy:$o, first:2){ totalCount edges { node { id text createdAt articleReplies { reply { id type text reference } } } } } }",
    "variables": {
      "f": { "replyCount": { "GTE": 1 } },
      "o": [ { "createdAt": "DESC" } ]
    }
  }'
echo -e "\n"

echo "=== 3) 關鍵字比對（模擬 ScamCompass 查一段可疑訊息）==="
curl -s -X POST "$ENDPOINT" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "query($text:String){ ListArticles(filter:{moreLikeThis:{like:$text}}, first:3){ edges { node { id text articleReplies { reply { type text } } } } } }",
    "variables": { "text": "投資 穩賺 加我LINE" }
  }'
echo -e "\n"
echo "若三段都回傳 JSON（data 欄位有值），代表 API 可正常呼叫並取得資料。"
