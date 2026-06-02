// Cofacts GraphQL API 驗證 (Node 18+，內建 fetch，免安裝套件)
// 用法：node cofacts-api-test.js
const ENDPOINT = "https://api.cofacts.tw/graphql";

async function gql(query, variables = {}) {
  const res = await fetch(ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables }),
  });
  return res.json();
}

(async () => {
  // 1) 連線測試
  console.log("1) 連線：", JSON.stringify(await gql("{ __typename }")));

  // 2) 取最新已查核訊息
  const latest = await gql(
    `query($f:ListArticleFilter,$o:[ListArticleOrderBy]){
       ListArticles(filter:$f, orderBy:$o, first:2){
         totalCount
         edges{ node{ id text createdAt
           articleReplies{ reply{ id type text } } } }
       } }`,
    { f: { replyCount: { GTE: 1 } }, o: [{ createdAt: "DESC" }] }
  );
  console.log("\n2) 最新已查核訊息 totalCount =", latest?.data?.ListArticles?.totalCount);
  for (const e of latest?.data?.ListArticles?.edges ?? []) {
    console.log("  -", (e.node.text || "").slice(0, 40).replace(/\n/g, " "),
      "| 回覆判定:", e.node.articleReplies.map(r => r.reply.type).join(","));
  }

  // 3) 關鍵字比對（ScamCompass 實際使用情境）
  const search = await gql(
    `query($t:String){ ListArticles(filter:{moreLikeThis:{like:$t}}, first:3){
       edges{ node{ id text articleReplies{ reply{ type } } } } } }`,
    { t: "每年夏天，有一種死亡準時降臨，死者全是孩子，死前都吃過同一種水果，醫生給這件事起了個名字叫荔枝病" }
  );
  console.log("\n3) 關鍵字比對命中:", search?.data?.ListArticles?.edges?.length ?? 0, "筆");

  console.log("\n✅ 若以上都有資料，代表 Cofacts GraphQL API 可正常呼叫。");
})().catch(err => console.error("❌ 呼叫失敗：", err));
