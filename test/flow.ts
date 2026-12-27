import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { createApp } from "../src/app.ts";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

/** 外部通信を行わず、実際の SDK クライアントで認可から検索、トークン更新まで検証する。 */
test("ChatGPT consent, PKCE, MCP search and rotation", async (t) => {
  /** テスト専用の発行者、管理用の合言葉、PKCE 検証文字列。 */
  const origin = "https://example.org",
    password = "x".repeat(40),
    verifier = "v".repeat(50);
  /** 固定の CIMD URL と許可されたコールバックの組。 */
  const client_id = "https://chatgpt.com/oauth/client.json",
    redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect";
  /** テスト終了時に破棄し、実運用のトークンと分離するメモリ内 DB。 */
  const db = new DatabaseSync(":memory:");
  /** 不一致の CIMD を返す状態から正常な状態に切り替えるフラグ。 */
  let valid = false;
  /** 検索条件と API 呼び出し回数を検証するための送信先履歴。 */
  const searches = [];
  /** CIMD 取得と Bluesky 検索を模擬応答に差し替えたテスト対象。 */
  let app = createApp(
    { PUBLIC_URL: origin, ADMIN_SECRET: password },
    db,
    async (url) => {
      if (String(url) === client_id)
        return Response.json({
          client_id: valid ? client_id : "wrong",
          redirect_uris: [redirect_uri],
          token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
          response_types: ["code"],
          grant_types: ["authorization_code", "refresh_token"],
        });
      searches.push(String(url));
      if (url.searchParams.get("q") === "busy")
        return new Response("private upstream details", { status: 429 });
      return Response.json({
        posts: [
          {
            author: { did: "did:plc:test", handle: "test.example" },
            uri: "at://did:plc:test/app.bsky.feed.post/abc",
            record: { text: "hello", createdAt: "2026-12-25T00:00:00Z" },
          },
        ],
      });
    }
  );
  t.after(() => db.close());
  /** テスト用の相対パスを解決する基準 URL。 */
  const base = origin;
  /**
   * ポートを開かずに Express へ HTTP リクエストを渡す。
   * @param url - テスト対象の URL。
   * @param init - SDK またはテストが指定したリクエスト設定。
   * @returns Express の出力から再構成した Fetch API の応答。
   */
  const fetch = async (url, init) => {
    /** フォームのエンコードとヘッダーを Fetch API で正規化した要求。 */
    const r = new Request(url, init);
    /** Content-Length の計算にも使う送信バイト列。 */
    const body = Buffer.from(await r.arrayBuffer());
    /** ホスト、パス、クエリを取り出すための解析済み URL。 */
    const u = new URL(r.url);
    /** 未接続のソケットを使って Express に渡す受信ストリーム。 */
    const req = new IncomingMessage(new Socket());
    req.method = r.method;
    req.url = u.pathname + u.search;
    req.headers = {
      host: u.host,
      ...Object.fromEntries(r.headers),
      "content-length": String(body.length),
    };
    req.rawHeaders = Object.entries(req.headers).flat();
    req.push(body);
    req.push(null);
    /** ネットワークへ書き出す代わりに本文をメモリに集める応答。 */
    const res = new ServerResponse(req);
    return new Promise((resolve, reject) => {
      /** 書き込み順に連結して応答本文を復元するバイト列の配列。 */
      const chunks = [];
      res.write = (chunk) => {
        chunks.push(Buffer.from(chunk));
        return true;
      };
      res.end = (chunk) => {
        if (chunk) chunks.push(Buffer.from(chunk));
        resolve(
          new Response(
            [202, 204, 304].includes(res.statusCode)
              ? null
              : Buffer.concat(chunks),
            { status: res.statusCode, headers: res.getHeaders() }
          )
        );
        res.emit("close");
      };
      app(req, res, reject);
    });
  };
  await t.test(
    "OAuth discovery and rejection of unauthenticated requests",
    async () => {
      /** 認可情報を持たないクライアントへの 401 応答。 */
      const denied = await fetch(base + "/mcp");
      assert.equal(denied.status, 401);
      assert.ok(
        denied.headers
          .get("www-authenticate")
          .includes(base + "/.well-known/oauth-protected-resource/mcp")
      );
      /** クライアントが認可方式を判定するための公開メタデータ。 */
      const metadata = await (
        await fetch(base + "/.well-known/oauth-authorization-server")
      ).json();
      assert.equal(metadata.client_id_metadata_document_supported, true);
      assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
      assert.equal(
        (
          await fetch(base + "/mcp", {
            headers: { origin: "https://other.example" },
          })
        ).status,
        403
      );
    }
  );
  /** 認可要求とトークン交換の間で一致させるクライアント ID とリソース。 */
  const common = { client_id, resource: origin + "/mcp" };
  /** 正常系と不正なパラメーターの検証に共用する認可 URL。 */
  const authorize =
    base +
    "/authorize?" +
    new URLSearchParams({
      ...common,
      redirect_uri,
      response_type: "code",
      state: "ok",
      code_challenge_method: "S256",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    });
  await t.test(
    "Reject foreign redirect, plain PKCE and mismatched CIMD",
    async () => {
      for (const [key, value] of [
        ["redirect_uri", "https://other.example"],
        ["code_challenge_method", "plain"],
      ]) {
        /** 検証対象の項目だけを書き換えるために複製した URL。 */
        const url = new URL(authorize);
        url.searchParams.set(key, value);
        assert.equal((await fetch(url)).status, 400);
      }
      assert.equal((await fetch(authorize)).status, 503);
    }
  );
  valid = true;
  /** 同意画面と一時 Cookie を発行する応答。 */
  const page = await fetch(authorize);
  await t.test(
    "Consent form preserves POST Origin and rejects opaque origins",
    async () => {
      assert.equal(page.headers.get("referrer-policy"), "strict-origin");
      /** ブラウザーが送信元を伏せた場合も認可しない。 */
      const denied = await fetch(base + "/authorize", {
        method: "POST",
        headers: { origin: "null" },
      });
      assert.equal(denied.status, 403);
    }
  );
  /** 次の要求に付けるために属性を除いた Cookie。 */
  const cookie = page.headers.get("set-cookie").split(";")[0];
  /** フォームに埋め込まれる値と同じ同意識別子。 */
  const ticket = cookie.split("=")[1];
  /** 正しい合言葉で承認した直後のリダイレクト応答。 */
  const approved = await fetch(base + "/authorize", {
    method: "POST",
    headers: { cookie, origin },
    redirect: "manual",
    body: new URLSearchParams({ ticket, password }),
  });
  /** 外部に移動せず発行者と認可コードを確認するための戻り先。 */
  const callback = new URL(approved.headers.get("location"));
  assert.equal(callback.searchParams.get("iss"), origin);
  /** 共通パラメーターに交換条件を加えてトークンエンドポイントへ送信する。 */
  const token = (params) =>
    fetch(base + "/token", {
      method: "POST",
      body: new URLSearchParams({ ...common, ...params }),
    });
  /** 一度だけ使用できる認可コードと対応する PKCE 検証文字列。 */
  const grant = {
    grant_type: "authorization_code",
    code: callback.searchParams.get("code"),
    code_verifier: verifier,
    redirect_uri,
  };
  assert.equal((await token({ ...grant, resource: origin })).status, 400);
  /** 最初の認可コード交換で得たアクセス用と更新用のトークン。 */
  const tokens = await (await token(grant)).json();
  assert.equal((await token(grant)).status, 400);
  /** 実際の MCP 初期化とツール呼び出しを行う SDK クライアント。 */
  const client = new Client({ name: "test", version: "1" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(base + "/mcp"), {
      fetch,
      requestInit: {
        headers: { Authorization: "Bearer " + tokens.access_token },
      },
    })
  );
  t.after(() => client.close());
  assert.equal((await client.listTools()).tools[0].name, "bsky_search");
  /** 最小限の入力で既定の検索条件が適用されたときのツール応答。 */
  const answer = await client.callTool({
    name: "bsky_search",
    arguments: { q: "test" },
  });
  assert.equal(JSON.parse(answer.content[0].text).posts[0].text, "hello");
  assert.equal(
    searches[0],
    "https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=test&sort=latest&limit=20"
  );
  /** 同じ認可済み接続で検索条件だけを変えてツールを呼び出す。 */
  const search = (args) =>
    client.callTool({ name: "bsky_search", arguments: args });
  await t.test("Forward Japanese query, filters and cursor", async () => {
    /** 日本語、予約文字、時差、カーソルを含む転送検証用の検索条件。 */
    const filters = {
      q: "井の頭公園駅 & 雪",
      lang: "ja",
      author: "test.example",
      since: "2026-12-24T04:00:00+09:00",
      until: "2026-12-25",
      sort: "top",
      limit: 10,
      cursor: "a+b/c=",
    };
    /** 投稿 URL の生成結果を検証する検索応答。 */
    const response = await search(filters);
    assert.equal(
      JSON.parse(response.content[0].text).posts[0].url,
      "https://bsky.app/profile/did%3Aplc%3Atest/post/abc"
    );
    assert.deepEqual(
      Object.fromEntries(new URL(searches.at(-1)).searchParams),
      { ...filters, limit: "10" }
    );
  });
  await t.test("Reject invalid input before contacting Bluesky", async () => {
    /** 不正入力が外部 API に届いていないことを確かめる基準回数。 */
    const count = searches.length;
    for (const args of [
      { q: " " },
      { q: "x", limit: 101 },
      { q: "x", since: "yesterday" },
    ])
      assert.equal((await search(args)).isError, true);
    assert.equal(searches.length, count);
  });
  await t.test(
    "Report rate limits without upstream response body",
    async () => {
      /** 上流の 429 応答から機密情報が漏れないことを検証する結果。 */
      const result = await search({ q: "busy" });
      assert.equal(result.isError, true);
      assert.equal(result.content[0].text, "Bluesky HTTP 429");
    }
  );
  await t.test(
    "Recover expired Bluesky sessions without retrying invalid requests",
    async () => {
      /** 認証要求ごとに異なるテスト用 JWT を生成するカウンター。 */
      let logins = 0;
      /** 検索時に実際に使用した認証ヘッダーの履歴。 */
      const headers = [];
      /** 同じ検索条件で異なる上流エラーを再現する。 */
      let error = "ExpiredToken";
      app = createApp(
        {
          PUBLIC_URL: origin,
          ADMIN_SECRET: password,
          BSKY_IDENTIFIER: "test.example",
          BSKY_APP_PASSWORD: "dummy",
        },
        db,
        async (url, init) => {
          if (String(url).endsWith(".createSession"))
            return Response.json({ accessJwt: "jwt" + ++logins });
          headers.push(init.headers.Authorization);
          if (headers.length === 2) return Response.json({ posts: [] });
          return Response.json(
            { error, message: "private details" },
            { status: 400 }
          );
        }
      );
      assert.equal((await search({ q: "井の頭公園" })).isError ?? false, false);
      assert.deepEqual(headers, ["Bearer jwt1", "Bearer jwt2"]);
      error = "InvalidRequest";
      assert.equal(
        (await search({ q: "test" })).content[0].text,
        "Bluesky HTTP 400 (InvalidRequest)"
      );
      assert.equal(headers.length, 3);
      assert.equal(logins, 2);
      error = "ExpiredToken";
      assert.equal(
        (await search({ q: "test" })).content[0].text,
        "Bluesky HTTP 400 (ExpiredToken)"
      );
      assert.equal(headers.length, 5);
      assert.equal(logins, 3);
    }
  );
  /** 使用済みの更新トークンによる再交換が拒否されることを確認する要求。 */
  const refresh = {
    grant_type: "refresh_token",
    refresh_token: tokens.refresh_token,
  };
  assert.equal((await token(refresh)).status, 200);
  assert.equal((await token(refresh)).status, 400);
});
