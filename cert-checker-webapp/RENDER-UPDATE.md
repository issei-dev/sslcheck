# Render PoCへの修正版反映手順

## 原因

ブラウザはRenderの公開URLをHTTPSで開くため、`POST /api/check`に次のようなOriginを付けます。

```text
Origin: https://<service-name>.onrender.com
```

一方、RenderのHTTPSリバースプロキシより内側では、アプリが認識するURLスキームがHTTPになる場合があります。旧実装はブラウザのHTTPS Originと内部のHTTP URLを直接比較したため、正しい画面からのPOSTも403にしていました。

## 修正方針

- Same-Origin検証は無効化しません。
- ブラウザから見える正規Originを`PUBLIC_ORIGIN`で明示します。
- `Origin`ヘッダーと`PUBLIC_ORIGIN`を完全一致で比較します。
- ワイルドカード、パス付きURL、ユーザー情報付きURLは起動時に拒否します。
- `X-Forwarded-Proto`や`X-Forwarded-Host`をクライアントから無条件に信頼しません。
- `ALLOWED_ORIGINS`は、追加の正規Originが本当に必要な場合だけ使用します。

## 変更ファイル

| ファイル | 変更内容 |
|---|---|
| `app/settings.py` | `PUBLIC_ORIGIN`追加、Origin設定値の形式検証 |
| `app/security.py` | 明示した公開Originによる完全一致検証 |
| `.env.example` | Renderを含むプロキシ環境向け設定例 |
| `tests/test_security.py` | HTTPS外部Origin／HTTP内部URLの検証テスト |
| `tests/test_api.py` | 公開OriginからのPOST受入テスト |
| `README.md` | Render設定と原因説明 |
| `RENDER-UPDATE.md` | GitHub／Renderへの反映手順 |

`Dockerfile`の変更は不要です。明示的な`PUBLIC_ORIGIN`を使うため、転送ヘッダーの全面信頼へ変更しません。

## GitHubへの反映

### 既存リポジトリを更新する場合

修正版一式から、上記の変更ファイルを既存リポジトリへ上書きします。その後、リポジトリのルートで実行します。

```bash
git status
git add app/settings.py app/security.py .env.example tests/test_security.py tests/test_api.py README.md RENDER-UPDATE.md
git commit -m "Fix same-origin validation behind Render HTTPS proxy"
git push origin main
```

デプロイブランチが`main`以外の場合は、現在Renderが参照しているブランチへpushします。

### GitHub画面だけで更新する場合

1. リポジトリで各変更ファイルを開きます。
2. 編集またはアップロードで修正版へ置き換えます。
3. Commit messageに`Fix same-origin validation behind Render HTTPS proxy`と入力します。
4. Renderが監視するブランチへコミットします。

## Renderへの反映

1. Renderダッシュボードで対象Web Serviceを開きます。
2. 画面上部のサービスURLを確認します。
3. `Environment`を開きます。
4. 次の環境変数を追加します。

```text
Key: PUBLIC_ORIGIN
Value: https://<実際のサービス名>.onrender.com
```

例:

```text
PUBLIC_ORIGIN=https://cert-checker-demo.onrender.com
```

5. 末尾に`/`を付けず、パスも付けません。
6. `ALLOWED_ORIGINS`へ`*`を設定しないでください。不要なら空欄のままにします。
7. 保存後、GitHub連携の自動デプロイを待ちます。自動デプロイを無効にしている場合は、最新コミットから手動デプロイします。
8. デプロイ完了後、ブラウザでハードリロードします。

## 確認手順

1. Renderの公開URLを直接開きます。
2. URLを1件入力します。
3. `一括チェック`を押します。
4. 一覧が表示されることを確認します。
5. ブラウザの開発者ツールで`POST /api/check`が200であることを確認します。

追加のセキュリティ確認として、別Originから同APIへPOSTすると403になることを維持します。

## まだ403になる場合

次を順に確認します。

1. `PUBLIC_ORIGIN`がブラウザのアドレスバーの`https://ホスト名`と一致しているか
2. 値に末尾の`/`やパスが含まれていないか
3. カスタムドメインで開いているのに、`onrender.com`の値を設定していないか
4. 環境変数保存後のデプロイが完了しているか
5. 古いコンテナではなく、修正コミットがデプロイされているか

カスタムドメインと`onrender.com`の両方を意図的に使う場合は、正規URLを`PUBLIC_ORIGIN`へ、追加URLを`ALLOWED_ORIGINS`へカンマ区切りで設定します。

```text
PUBLIC_ORIGIN=https://cert.example.co.jp
ALLOWED_ORIGINS=https://cert-checker-demo.onrender.com
```