# LINEJS for Muse

Muse（Metaのパーソナルエージェント）からLINEを操作するための、LINEJSのMuse向け適応版です。
上流は [@evex-dev/linejs](https://github.com/evex-dev/linejs)（MIT）。このフォルダは上流のフォークではなく、Museの環境で安全かつ安定して動かすためのラッパー・暗号化ヘルパー・スキル・手順書のセットです。

## なぜ作り替えが必要か

上流LINEJSは汎用のコーディングエージェント向けに作られていて、Museの環境ではそのまま動きません。実測で確認した差分は4つです。

1. **通信が落ちる**：LINEJSは自前のundici Agent（dispatcher）で通信するため、Museのegressプロキシを迂回します。MuseのVMから直接接続すると `ERR_SSL_WRONG_VERSION_NUMBER` でログイン自体が失敗します。対策として `bin/strip-dispatcher.mjs` でdispatcherを外し、プロキシ経由のデフォルト通信に戻します。これでログインセッション作成が200で通ることを確認済みです。
2. **MCPの登録先がない**：Museには任意のstdio MCPサーバーを登録する設定画面がありません。Museからは、MCPツール（`execute_linejs_cli`）と同じコマンド面を持つCLIを直接呼ぶ形にします。MCPサーバー自体は他のクライアント用にそのまま使えます。
3. **暗号化ゲートウェイで404**：デフォルトのLEGY暗号化ゲートウェイ経由だと、PIN入力後に `getProfile` が404でログインが失敗します（2026-12-11実測）。ラッパーが `--no-legy-encrypted` をデフォルト注入して回避します
4. **利用環境でログイン方式が変わる**：PCが使える人はQRコード方式（パスワード不要）、スマホだけの人はメールアドレス＋パスワード方式。どちらかはMuseがメッセージの送信元から判断して自動で選びます。スマホだけでもQR画像を保存してLINEのライブラリから読む代替はあります。

## 構成

- `bin/line` / `bin/line-wrapper.mjs`：セキュリティガードレール付きラッパー。`umask 077` 設定、プロキシ対策プリロード、`--no-legy-encrypted` 自動注入、1コマンド診断（`doctor`）、ポリシー管理（`policy`）、プロンプトインジェクション対策ガードレールを提供します
- `bin/strip-dispatcher.mjs`：プロキシ迂回を止めるプリロード
- `bin/space-crypto.mjs`：Museスペース向け端末内ハイブリッド暗号化（AES-256-GCM + RSA-OAEP）ヘルパー。使い捨て鍵ペアの生成（`0600`・15分自動失効）、フォームHTML出力、stdinからの復号・ログイン・秘密鍵のゼロ上書き削除を1コマンドで完結させます
- `bin/login-server.mjs`：ワンタイムURLのローカルログインサーバー。ハイブリッド暗号化（AES-256-GCM + RSA-OAEP）、ワンタイム送信ロック（2回目以降 `409`）、ボディ上限（4 KiB）、CSP / `Referrer-Policy: no-referrer` 等のセキュリティヘッダ付き。`--port 0 --dry-run` でLINEに接続せず復号経路を検証できます
- `bin/qr_png.py`：QRログイン用URLを `0600` 権限のPNGとして書き出します（スマホ保存→LINEライブラリ読み取り用）
- `install.sh` / `app-lock/`：ロックファイル付きで `@evex-dev/linejs-cli@0.1.6` を `npm ci --ignore-scripts` によりローカルインストールします
- `SKILL.md` / `skill.yaml`：Museのカスタムスキル定義（プロンプトインジェクション対策・誤送信防止ルール含む）
- `prompts/setup-prompt.md`：Museに貼るだけの依頼プロンプト
- `test/security.test.mjs`：ガードレール・暗号化・ワンタイムサーバーの自動テスト（`npm test`）

## 前提条件

- Node.js `^22.18.0 || ^24.11.0 || >=26.0.0`（`node --version` で確認）と npm
- git
- LINEアカウント（初回はサブアカウント推奨）

## インストール（Museにやらせる想定）

```sh
git clone https://github.com/yuga-hashimoto/linejs-muse.git
cd linejs-muse
bash install.sh
bin/line doctor --json
bin/line commands --json
```

テスト実行：

```sh
npm test
```

期待結果：`--version` は `0.1.6`、`commands --json` は133コマンド、未ログイン時の `auth status --json` は `PROFILE_NOT_FOUND` エラーが正常です（ログイン後に `authenticated: true` になります）。

## ログイン

LINE側の事前設定：メールアドレス登録、パスワード設定、設定→アカウント→「ログイン許可」オン。

利用環境で経路を分けます。**判断はMuse自身がやります**。Museはメッセージの送信元（Android/iOSアプリ、Web、デスクトップ）と利用可能なブラウザを知っているので、ユーザーに聞かずに経路を選べます。文脈で決まらないときだけ1つ質問します。

- **PCが使える人：QRコード方式**。`bin/line auth login --qr` を実行するとQRログインURLが発行されます。URLは秘密情報なので、チャットに平文で貼らず `bin/qr_png.py` でPNG化して画像として送り（URLは標準入力で渡す）、スマホのLINEで読み取ってもらいます。ログイン完了または期限切れでPNGは削除します。パスワードの受け渡し自体が不要で一番安全です
- **スマホだけの人：メールアドレス＋パスワード方式（`bin/space-crypto.mjs`）**。LINE側の事前設定が前提で、初回は認証番号（PIN）をLINEアプリに入力します。
  1. `node bin/space-crypto.mjs init` で使い捨て鍵ペアとハイブリッド暗号化フォームHTMLを生成
  2. Museが自動でログイン用スペースを作成し、端末内で暗号化された暗号文だけを保存。スペースのアクションは `save_ciphertext`（暗号文1件を保存・上書き）／`get_ciphertext`（暗号文と保存時刻を返す）／`clear_ciphertext`（削除）の3つだけに固定し、平文を保存・送信・ログに出す実装は禁止
  3. 暗号文を標準入力から `node bin/space-crypto.mjs login --session <sessionId>` へ渡して復号→CLIへパイプ（完了・失敗を問わず秘密鍵は `finally` でゼロ上書き削除）
- パスワードの受け渡し：チャットに平文を貼らないこと。`bin/line` でも `--password` のargv指定はブロックされます
- スマホだけでもQR画像（`bin/qr_png.py`）を保存してLINEのQRリーダーのライブラリから読む代替はあります

セッションは `~/.linejs/default.json`（`0600`）に保存されます。認証トークンとE2EEキーを含むため、共有・コミット厳禁です。

## コードレベルの安全ガードレール

プロンプト（`SKILL.md`）だけに頼らず、`bin/line` ラッパー側で以下を強制します（悪意あるLINEメッセージ経由のプロンプトインジェクション対策）。

- **認証情報ダンプ遮断**：`auth token` / `storage export` / `storage get` / `liff token` / `voom token` はデフォルトでブロック（手動メンテナンス時のみ `LINE_MUSE_ALLOW_SECRETS=1`）
- **平文パスワード引数禁止**：`--password` のコマンドライン指定を拒否（`--password-stdin` を強制）
- **破壊的操作・生APIの二段階ロック**：`auth logout` / `messages unsend` / `chats leave` / `chats kick` / `contacts block` / `storage clear|delete|set` / `api call` / `voom call` 等は `--confirm-destructive` なしで実行拒否
- **ポリシー制御（`~/.config/linejs-muse/policy.json`）**：`bin/line policy init` で作成可能。読み取り専用モード（`readOnly: true` または `LINE_MUSE_READONLY=1`）、宛先MIDホワイトリスト（`allowedRecipients`）／ブロックリスト（`blockedRecipients`）、送信レート制限（デフォルト1分10件・1時間60件）を設定可能
- **監査ログ**：書き込み・破壊的操作・ブロックイベントを `~/.linejs/muse-audit.jsonl`（`0600`）へ記録（本文・パスワード・トークンは記録しません）

## 運用ルール

- これはLINE公式APIではなく非公式クライアントです。利用規約違反の可能性とアカウント制限リスクがあります
- ログインは1回だけ。以後はセッションを再利用し、再ログインを繰り返しません
- 送信前に宛先と文面を提示してユーザーのOKを待ちます。送信後は読み直して確認します
- 一斉送信・スパム的自動化はしません

## 状態

- 2026-12-11：CLI導入、133コマンド確認、MCP起動確認、プロキシ対策でログインセッション作成200を確認
- 2026-12-11：メール方式ログイン完了を実測（スペース内暗号化でパスワード受け渡し→PIN入力→セッション保存0600）。`auth status` 認証済み、`chats list` 読み取り成功
- 2026-12-11：自分宛てテスト送信→読み直し確認まで実測完了（E2EE）
- 2026-12-11：ラッパーセキュリティガードレール、`doctor` / `policy`、ハイブリッド暗号化ヘルパー（`space-crypto.mjs`）、`login-server.mjs` 堅牢化、自動テスト追加
