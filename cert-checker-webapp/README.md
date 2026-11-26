# 社内SSL/TLS証明書 一括チェッカー

複数URLのサーバー証明書を1回の操作で確認する、社内限定のWebアプリです。配置先を固定しないDocker対応版です。

## 現在の方針

- **利用範囲:** 社内限定
- **配置先:** 未定
- **配布方式:** Dockerコンテナ
- **認証:** 会社の認証済みリバースプロキシから渡されるユーザー情報を検証
- **保存:** 入力URLと調査結果は保存しない
- **対象:** 既定では公開IPだけ。社内IP、localhost、リンクローカル、クラウドメタデータIPは拒否

## 主な機能

- 最大100 URLを一括確認。環境変数で1～500件に変更可能
- 最大10接続を並列実行
- CA推定、Issuer、Subject、SAN、有効期間、残日数
- ホスト名一致、証明書チェーン、公開鍵、署名方式
- TLSバージョン、暗号スイート、応答時間
- CA、状態、期限、文字列で絞り込み
- 表示中の結果をCSV保存

## ローカルプレビュー

Dockerが使える開発端末で次を実行します。

```bash
docker compose up --build
```

ブラウザで `http://127.0.0.1:8000` を開きます。`compose.yaml`はループバックだけに公開する開発用です。社内本番環境にはそのまま使わないでください。

Dockerを使わない開発方法:

```bash
python -m venv .venv
# Windows
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# macOS / Linux
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## 社内環境への配置

本番は次の順序にします。

```text
社内ユーザー
  ↓ HTTPS
会社のSSO／認証済みリバースプロキシ
  ↓ 認証ヘッダー付き・非公開ネットワーク
このWebアプリ
  ↓ DNS + TLS
調査対象の公開Webサイト
```

### 必須設定

`.env.example`を基に、実行環境へシークレットではない設定値を登録します。

```text
APP_ENV=production
AUTH_MODE=proxy
PUBLIC_ORIGIN=https://<ブラウザから開く公開ホスト名>
TRUSTED_PROXY_IPS=<認証プロキシのIPまたはCIDR>
ALLOWED_ORIGINS=
```

`PUBLIC_ORIGIN`は、ブラウザのアドレスバーに表示されるOriginを完全一致で指定します。末尾の`/`、パス、ワイルドカードは指定しません。例: `https://cert-checker-demo.onrender.com`。

RenderなどでHTTPSをリバースプロキシが終端する場合、ブラウザのOriginは`https://...`でも、アプリが受け取る内部URLは`http://...`になる場合があります。本アプリは`PUBLIC_ORIGIN`とブラウザの`Origin`ヘッダーを比較するため、転送ヘッダーを無条件に信頼せずにSame-Origin検証を維持できます。

本番モードでは`AUTH_MODE=development`を指定すると起動を拒否します。`AUTH_MODE=proxy`では次をすべて確認します。

1. 接続元が`TRUSTED_PROXY_IPS`内であること
2. 認証プロキシがユーザー名またはメールアドレスを付与していること
3. `ALLOWED_GROUPS`設定時は利用者が許可グループに含まれること

認証プロキシは、ブラウザから来た同名の認証ヘッダーを必ず削除し、認証後の値で上書きしてください。サンプルは`deploy/nginx-auth-proxy.example.conf`です。

### 配置先別の考え方

| 候補 | 認証方法 | このアプリへの接続 |
|---|---|---|
| Azure App Service / Container Apps | Microsoft Entra IDまたは社内認証ゲートウェイ | プライベート接続またはアクセス制限を推奨 |
| AWS ECS / App Runner | ALB認証または社内SSOプロキシ | ALB／プロキシからだけ到達可能にする |
| Google Cloud Run | IAPまたは社内SSOプロキシ | 認証プロキシからの呼び出しに限定 |
| 社内Kubernetes | IngressのOIDC連携 | Serviceを外部公開しない |
| 社内VM | 承認済みリバースプロキシ | 8000番をプロキシ以外から遮断 |

配置先が決まったら、その基盤に合わせて認証ヘッダー名とネットワーク制限を確定します。

## SSRF対策

本アプリは入力されたホストへサーバー側から接続するため、SSRF対策が必須です。

- DNS解決した全IPを検査
- 既定でグローバルIP以外を拒否
- 検査済みIPへ直接TCP接続し、TLSのSNIには元のホスト名を使用
- 最大URL数、URL長、同時接続数、接続タイムアウトを制限
- 利用者単位の簡易レート制限
- `ALLOWED_TARGET_DOMAINS`による対象ドメイン制限に対応
- `ALLOW_PRIVATE_TARGETS=false`を既定値とする

社内IPを確認する要件が正式に追加されるまで、`ALLOW_PRIVATE_TARGETS`を有効にしないでください。

## その他のセキュリティ対策

- Same-Origin確認
- CSP、クリックジャッキング防止、MIME sniffing防止
- API仕様画面を本番・開発とも非公開
- コンテナを非rootユーザーで実行
- 読み取り専用ファイルシステム、Linux Capability全削除のCompose例
- ログには利用者ID、件数、正常件数だけを記録し、入力URLは記録しない
- アプリ内に秘密情報を保持しない

## Render PoCのOrigin設定

Renderダッシュボードで対象サービスを開き、`Environment`に次を追加します。

```text
PUBLIC_ORIGIN=https://<実際のサービス名>.onrender.com
```

例:

```text
PUBLIC_ORIGIN=https://cert-checker-demo.onrender.com
```

値は画面を開いているURLのOrigin部分と完全に一致させます。カスタムドメインへ切り替えた場合は、そのOriginへ更新します。`https://*.onrender.com`のようなワイルドカードは拒否されます。

PoCで現在`APP_ENV=development`、`AUTH_MODE=development`を使用している場合でも、`PUBLIC_ORIGIN`は設定してください。これは認証設定ではなく、POST元を検証する設定です。本番移行時は前述の認証プロキシ構成へ変更します。

## API

- `GET /healthz`: 生存確認。認証不要
- `GET /readyz`: 起動確認。認証不要
- `GET /api/session`: 認証状態と最大件数
- `POST /api/check`: 証明書の一括確認

ヘルスチェック以外は認証が必要です。

## 判定の優先順

1. 入力エラーまたはTLS接続失敗
2. 有効期間開始前
3. 有効期限切れ
4. ホスト名不一致
5. 証明書チェーン警告
6. 有効期限30日以内
7. 有効期限90日以内
8. 正常

## 制約

- CA名はリーフ証明書のIssuer文字列からの推定です。契約先CAの断定ではありません。
- 失効状態の明示的なOCSP／CRL確認とCTログ検索には未対応です。
- メモリ内の簡易レート制限です。複数インスタンス化する場合はAPI GatewayやRedis等の共有制限へ置き換えてください。
- 調査対象サイト側では、このWebアプリの送信元IPからのTLS接続として観測されます。