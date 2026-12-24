import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import type { Express } from "express";
import { z } from "zod";

/** 許可する ChatGPT のクライアント ID。CIMD の取得先もこの固定 URL に限定する。 */
const client = "https://chatgpt.com/oauth/client.json";
/** 認可コードを返せる唯一のコールバック URL。CIMD の登録内容とも照合する。 */
const redirect = "https://chatgpt.com/connector_platform_oauth_redirect";
/** 公開投稿の検索だけを許可する MCP 側のスコープ。 */
const scope = "bluesky.read";
/**
 * SHA-256 の結果をパディングなしの Base64URL で表す。
 * @param value - PKCE の検証文字列、トークン、または比較対象の合言葉。
 * @returns 43 文字のダイジェスト。
 */
const hash = (value: string) =>
  createHash("sha256").update(value).digest("base64url");

/**
 * ChatGPT 向けの OAuth 認可エンドポイントと MCP のアクセス制御を登録する。
 * @remarks
 * MCP のルートより先に呼び出す。認可要求時に固定 URL の CIMD を確認し、
 * 認可コード交換時に PKCE S256 を検証する。更新トークンは使用ごとに交換する。
 * @param app - URL エンコード形式のフォームを解析できる Express アプリ。
 * @param issuer - 末尾にスラッシュを含まない公開 HTTPS オリジン。
 * @param password - 管理者が同意画面で入力する 32 文字以上の合言葉。
 * @param db - この発行者専用の SQLite 接続。呼び出し側で管理する。
 * @param request - CIMD 取得に使用する fetch 互換関数。
 * @throws 発行者の形式または合言葉の長さが不正な場合。
 */
export function auth(
  app: Express,
  issuer: string,
  password: string,
  db: DatabaseSync,
  request: typeof fetch
) {
  if (
    new URL(issuer).origin !== issuer ||
    !issuer.startsWith("https://") ||
    password.length < 32
  )
    throw Error(
      "Set PUBLIC_URL (HTTPS origin) and ADMIN_SECRET (32+ characters)"
    );
  /** 認可要求とトークン要求の両方で完全一致を求める MCP リソース URL。 */
  const resource = issuer + "/mcp";
  db.exec(
    "CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, kind TEXT, expires INTEGER, data TEXT)"
  );
  /**
   * 期限切れの行を削除し、乱数から生成した識別子のハッシュを保存する。
   * @param kind - 同意、認可コード、アクセス、更新を区別する用途。
   * @param ttl - 発行から失効までの秒数。DB ではミリ秒の絶対時刻に変換する。
   * @param data - 認可要求の JSON、PKCE チャレンジ、または空文字列。
   * @returns クライアントに渡す識別子の原文。
   */
  function issue(kind: string, ttl: number, data = "") {
    /** 256 ビットの乱数を URL と Cookie で扱える形式にした値。 */
    const token = randomBytes(32).toString("base64url");
    db.prepare("DELETE FROM grants WHERE expires<=?").run(Date.now());
    db.prepare("INSERT INTO grants VALUES (?,?,?,?)").run(
      hash(token),
      kind,
      Date.now() + ttl * 1000,
      data
    );
    return token;
  }
  /**
   * 有効な行の削除とデータ取得を一つの SQL 文で行い、二重使用を防ぐ。
   * @param kind - この操作で受け付ける用途。
   * @param value - フォームから受け取った未検証の識別子。
   * @returns 保存データ。空文字列も成功を示し、無効な場合だけ undefined を返す。
   */
  function consume(kind: string, value: unknown) {
    if (typeof value !== "string") return;
    return db
      .prepare(
        "DELETE FROM grants WHERE id=? AND kind=? AND expires>? RETURNING data"
      )
      .get(hash(value), kind, Date.now())?.data as string | undefined;
  }
  app.use((_req, res, next) => {
    res.set({
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    });
    next();
  });
  app.get(
    [
      "/.well-known/oauth-protected-resource/mcp",
      "/.well-known/oauth-protected-resource",
    ],
    (_, res) => {
      res.json({
        resource,
        authorization_servers: [issuer],
        scopes_supported: [scope],
      });
    }
  );
  app.get("/.well-known/oauth-authorization-server", (_, res) => {
    res.json({
      issuer,
      authorization_endpoint: issuer + "/authorize",
      token_endpoint: issuer + "/token",
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: [scope],
    });
  });
  /** 認可要求の検証規則。外部への問い合わせ前にクライアントと戻り先を限定する。 */
  const params = z.object({
    client_id: z.literal(client),
    redirect_uri: z.literal(redirect),
    resource: z.literal(resource),
    response_type: z.literal("code"),
    scope: z.literal(scope).optional(),
    state: z.string().max(2048).optional(),
    code_challenge_method: z.literal("S256"),
    code_challenge: z.string().regex(/^[\w-]{43}$/),
  });
  app.get("/authorize", async (req, res) => {
    /** 検証に成功した場合のみ同意画面に引き継ぐクエリ。 */
    const parsed = params.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }
    try {
      /** リダイレクトを拒否し、最大 5 秒待つ CIMD の応答。 */
      const r = await request(client, {
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
      if (!r.ok) throw Error();
      /** 取得直後の未検証のクライアントメタデータ。 */
      const doc = await r.json();
      /** 複数方式の宣言を優先し、旧形式の単一方式も配列にそろえた値。 */
      const methods = doc.token_endpoint_auth_methods_supported ?? [
        doc.token_endpoint_auth_method,
      ];
      if (
        doc.client_id !== client ||
        !Array.isArray(doc.redirect_uris) ||
        !doc.redirect_uris.includes(redirect) ||
        !Array.isArray(methods) ||
        !methods.includes("none") ||
        !doc.response_types?.includes("code") ||
        !doc.grant_types?.includes("authorization_code")
      )
        throw Error();
    } catch {
      res.status(503).send("CIMD verification failed");
      return;
    }
    /** フォームと Cookie を同じ認可要求に結び付ける、5 分間有効な使い捨て識別子。 */
    const ticket = issue("consent", 300, JSON.stringify(parsed.data));
    // フォーム POST の Origin を維持し、認可クエリは Referer に含めない。
    res.set("Referrer-Policy", "strict-origin");
    res.cookie("__Host-consent", ticket, {
      secure: true,
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      maxAge: 300000,
    });
    res.send(
      `<!doctype html><meta charset=utf-8><title>Bluesky Search</title><h1>ChatGPT に Bluesky 検索を許可</h1><p>公開投稿の読み取り専用。自分で接続を開始した場合のみ承認してください。</p><form method=post action="/authorize"><input type=hidden name=ticket value="${ticket}"><label>管理用の合言葉 <input type=password name=password required></label><button>許可する</button></form>`
    );
  });
  app.post("/authorize", (req, res) => {
    /** 同意フォームから受け取る識別子と管理用の合言葉。 */
    const { ticket, password: input } = req.body ?? {};
    if (
      req.headers.origin !== issuer ||
      typeof ticket !== "string" ||
      !req.headers.cookie?.split(/; */).includes("__Host-consent=" + ticket)
    ) {
      res.sendStatus(403);
      return;
    }
    /** 一度だけ取り出せる認可要求。合言葉が不正でも再使用できない。 */
    const data = consume("consent", ticket);
    if (
      !data ||
      typeof input !== "string" ||
      !timingSafeEqual(Buffer.from(hash(input)), Buffer.from(hash(password)))
    ) {
      res.sendStatus(403);
      return;
    }
    /** 呼び出し元に返す状態値と、認可コードに関連付ける PKCE チャレンジ。 */
    const { state, code_challenge } = JSON.parse(data);
    /** 発行者と 60 秒間有効な認可コードを付加する固定の戻り先。 */
    const url = new URL(redirect);
    if (state !== undefined) url.searchParams.set("state", state);
    url.searchParams.set("iss", issuer);
    url.searchParams.set("code", issue("code", 60, code_challenge));
    res.redirect(303, url.href);
  });
  app.post("/token", (req, res) => {
    /** コード交換または更新に使う、検証前のフォーム値。 */
    const b = req.body ?? {};
    /** 失敗した検証項目を外部に明かさず、共通の OAuth エラーを返す。 */
    const invalid = () => res.status(400).json({ error: "invalid_grant" });
    if (
      !req.is("application/x-www-form-urlencoded") ||
      b.client_id !== client ||
      b.resource !== resource ||
      (b.scope !== undefined && b.scope !== scope)
    ) {
      invalid();
      return;
    }
    if (b.grant_type === "authorization_code") {
      if (
        b.redirect_uri !== redirect ||
        typeof b.code_verifier !== "string" ||
        !/^[\w.~-]{43,128}$/.test(b.code_verifier) ||
        consume("code", b.code) !== hash(b.code_verifier)
      ) {
        invalid();
        return;
      }
    } else if (b.grant_type === "refresh_token") {
      if (consume("refresh", b.refresh_token) === undefined) {
        invalid();
        return;
      }
    } else {
      res.status(400).json({ error: "unsupported_grant_type" });
      return;
    }
    res.json({
      access_token: issue("access", 3600),
      expires_in: 3600,
      token_type: "Bearer",
      refresh_token: issue("refresh", 2592000),
      scope,
    });
  });
  app.use("/mcp", (req, res, next) => {
    /** Authorization ヘッダーから抽出した候補。用途と期限は DB で検証する。 */
    const token =
      req.headers.authorization?.match(/^Bearer ([\w-]{43})$/i)?.[1];
    if (
      token &&
      db
        .prepare(
          "SELECT 1 FROM grants WHERE id=? AND kind='access' AND expires>?"
        )
        .get(hash(token), Date.now())
    ) {
      next();
      return;
    }
    res
      .set(
        "WWW-Authenticate",
        `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource/mcp", scope="${scope}"`
      )
      .sendStatus(401);
  });
}
