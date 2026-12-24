# Bluesky Search MCP

Node.js 26 + TypeScript。個人用の読み取り専用 Streamable HTTP サーバー。

1. `cp .env.example .env && chmod 600 .env`。PUBLIC_URL を専用の HTTPS オリジンに変更（末尾の / は不要）。ADMIN_SECRET は `openssl rand -hex 32` の出力を設定する。
2. 匿名検索なら BSKY_IDENTIFIER と BSKY_APP_PASSWORD は空欄。403 等で認証が必要な場合は bsky.social のハンドルと専用アプリパスワードを両方設定する。通常のパスワードは使用しない。
3. `docker compose up -d --build`。ホスト上のリバースプロキシから 127.0.0.1:18081 へ全パスを転送する。別コンテナからは共有ネットワークに接続して bluesky-search:3000 を使う。キャッシュとクエリ文字列のログは無効化し、/authorize にレート制限を設定する。
4. `curl -i http://127.0.0.1:18081/health` が 200、公開 URL の /mcp が未認証で 401 を返すことを確認する。
5. ChatGPT の接続先は PUBLIC_URL に /mcp を追加。OAuth と CIMD を選択し、自分のドメインの承認画面でのみ ADMIN_SECRET を入力する。

ChatGPT の固定 CIMD (https://chatgpt.com/oauth/client.json) のみ許可。RFC 9207 の iss を返す。公開クライアント方式 (none) と PKCE S256 を使う。クライアント署名の検証、DCR、他クライアントには未対応。認可・トークン要求には resource として /mcp の完全 URL が必要。スコープは bluesky.read。アクセスは1時間、更新は30日で毎回交換。認可情報は SQLite に保存する。専用DBを他の公開URLと共有しない。合言葉の変更だけでは既存のトークンは失効しない。全失効する場合は停止して専用DB内の grants テーブルを空にする。

## 検索

`bsky_search` の例。日時はタイムゾーン付きの ISO 8601 または YYYY-MM-DD。次ページは同じ条件に cursor を加える。limit は1〜100、既定20。sort は latest または top。

```json
{"q":"井の頭公園駅","lang":"ja","since":"2026-12-24T04:00:00+09:00","until":"2026-12-25T04:00:00+09:00","limit":10}
```

## 開発

`npm ci --registry=https://registry.npmjs.org/` → `npm run check` → `npm test` → `npm start`。ローカルは 127.0.0.1:3000。テストは外部APIを模擬し、HTTPポートを開かず SDK クライアントから呼び出す。

## CI

GitHub Actions は push、プルリクエスト、手動実行で起動する。Node.js 26 で npm ci、型チェック、テストがすべて成功した場合のみ linux/amd64 イメージをビルドする。イメージの OS と CPU を検査し、コンテナを起動して /health の応答と未認証の /mcp が 401 を返すことを確認する。テストには実際のアカウントやシークレットは不要。イメージはランナー内でのみ使用し、レジストリには公開しない。
