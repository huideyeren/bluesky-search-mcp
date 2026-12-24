# Bluesky Search MCP

Node.js 26 + TypeScript。個人用の読み取り専用 Streamable HTTP サーバー。

1. `cp .env.example .env && chmod 600 .env`。PUBLIC_URL を専用の HTTPS オリジンに変更（末尾の / は不要）。ADMIN_SECRET は `openssl rand -hex 32` の出力を設定する。
2. 匿名検索なら BSKY_IDENTIFIER と BSKY_APP_PASSWORD は空欄。403 等で認証が必要な場合は bsky.social のハンドルと専用アプリパスワードを両方設定する。通常のパスワードは使用しない。
3. 公開済みイメージを使う場合は `docker compose pull` → `docker compose up -d`。初回リリース前やローカルビルド時は `docker compose -f compose.build.yml up -d --build`。ホスト上のリバースプロキシから 127.0.0.1:18081 へ全パスを転送する。別コンテナからは共有ネットワークに接続して bluesky-search:3000 を使う。キャッシュとクエリ文字列のログは無効化し、/authorize にレート制限を設定する。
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

## CI とリリース

ブランチへの push、PR、手動実行、GitHub Release の公開時に Node.js 26 で依存関係のインストール、型チェック、テストを実行する。成功したら linux/amd64 イメージをビルドし、OS・CPU、起動後の /health、未認証の /mcp（401）を検査する。起動中の接続リセットも再試行する。

GitHub Release を公開したときだけ、検査済みのイメージを `ghcr.io/huideyeren/bluesky-search-mcp` へ送信する。タグの push や下書き保存だけでは公開されない。

- 正式版はリリースタグ（例 `v0.1.0`）と `latest` を更新する。旧バージョンを正式版として後から公開した場合も latest は移動する。
- プレリリースはリリースタグのみ更新する。Docker で使えるタグを選び、latest は予約する。
- 初回公開後に GHCR のパッケージ公開範囲を確認する。非公開のまま使う場合は配備先で読み取り権限のあるアカウントで `docker login ghcr.io` を実行する。

配備先では compose.yml と .env を同じディレクトリに置く。既定は latest。特定の版に固定するには .env に `IMAGE_TAG=v0.1.0` のように指定する。更新時は同じ Compose プロジェクトで以下を実行し、認可 DB の名前付きボリュームを引き継ぐ。

```sh
docker compose pull
docker compose up -d
docker compose logs --tail=50 bluesky-search
```
