import { DatabaseSync } from "node:sqlite";
import { createApp } from "./app.ts";
/** 起動時に一度だけ生成するアプリ。DB_PATH 未指定時は作業ディレクトリの auth.sqlite に認可情報を保存する。 */
const app = createApp(
  process.env,
  new DatabaseSync(process.env.DB_PATH || "auth.sqlite")
);
app.listen(Number(process.env.PORT || 3000), process.env.HOST || "127.0.0.1");
