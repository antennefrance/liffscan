# liffscan

**LINE ミニアプリ / LIFF アプリの脆弱性診断ツール。** URL を渡すだけで、環境の用意から診断、レポート作成まで自動で行います。

```bash
liffscan scan https://miniapp.line.me/1650000000-xxxxxxxx
```

> [!IMPORTANT]
> **自分が所有する、または診断の許可を得たアプリにだけ使ってください。**
> LINE 社のサーバー（`*.line.me`、`line-scdn.net` など）はソースコードで固定的に診断対象外になっており、設定では変えられません。
> 改ざん系のテストとアクティブスキャンは、[所有確認](#所有確認)を通ったオリジンにしか実行されません。

## 何をするか

```
liffscan scan <LIFF URL>
 ├ 1. 環境を用意     ZAP（Docker / 無ければ Java ごと自動取得）、Chrome（無ければ Chrome for Testing を自動取得）
 ├ 2. ログイン       ZAP 経由のブラウザで LINE ログイン（本人が操作）。完了を自動検知し、2 回目以降は省略
 ├ 3. 巡回           自社オリジン内のリンクと安全なボタンを辿る（削除・購入・送信などは押さない）
 ├ 4. 方式の判別     記録した通信から LINE 認証の実装方式と API の場所を自動判別
 ├ 5. 所有確認       /.well-known/liffscan-verify.txt を確認
 ├ 6. 認証テスト     なりすまし系の検査（ZAP では見つからないもの）
 └ 7. ZAP スキャン   パッシブ（常に）+ アクティブ（--active かつ所有確認済み）→ レポート
```

### LINE 認証の実装方式（自動判別）

| 判定 | 実装 | 主な検査 |
|---|---|---|
| **A** 交換方式 | ID トークンを自社セッション（Cookie など）に交換 | 交換エンドポイントが偽造・別チャネルのトークンでセッションを発行しないか |
| **B** ID トークン送信 | 毎回 `Authorization: Bearer <IDトークン>` | 署名改ざん、`alg:none`、`sub` 書き換え、期限切れ、`aud` 未検証 |
| **C** アクセストークン送信 | サーバーが LINE に問い合わせて利用者を特定 | 別チャネルのトークン流用（`client_id` 未検証） |
| **D** userId のみ | トークンを送らず userId で利用者を識別 | 方式そのものがなりすまし可能 |

すべての方式で、認証なしアクセスと userId の改ざん（IDOR）も確認します。

## インストール

```bash
# リリースのバイナリ（macOS / Linux）
curl -fsSL https://github.com/antennefrance/liffscan/releases/latest/download/liffscan-$(uname -s)-$(uname -m).tar.gz | tar xz
sudo mv liffscan /usr/local/bin/

# ソースから
cargo install --git https://github.com/antennefrance/liffscan
```

必要なものは自動で用意されます。状態の確認は `liffscan doctor`、事前のダウンロードは `liffscan setup` で行えます。

| 必要なもの | 用意の仕方 |
|---|---|
| ZAP 2.16.1 | Docker があればコンテナで起動。無ければ Eclipse Temurin 17 と ZAP を `~/.liffscan` に自動ダウンロード |
| Chrome | インストール済みの Chrome / Chromium / Edge。無ければ Chrome for Testing を自動ダウンロード |

ZAP の証明書は、liffscan が起動したブラウザだけで受け入れます。OS の証明書ストアやプロキシ設定は変更しません。

## 使い方

```bash
# パッシブ診断 + LINE 認証テスト（所有確認済み、またはローカルの場合）
liffscan scan https://miniapp.line.me/1650000000-xxxxxxxx

# ステージングでアクティブスキャンも行う
liffscan scan https://liff.line.me/1650000000-xxxxxxxx --active

# 検査の精度を上げる（どちらも自分で用意したテスト用のもの）
liffscan scan <URL> \
  --other-user-id U<自分の2つ目のテストアカウントのuserId> \
  --foreign-token <自分が管理する別のLIFFチャネルで取得したトークン>
```

| オプション | 説明 |
|---|---|
| `--active` | アクティブスキャン（SQLi、XSS など攻撃的な検査）。所有確認済みのオリジンのみ |
| `--other-user-id` | userId 改ざんテストで「他人」役にする userId。無い場合は架空の ID で代用し、判定できないときは「要確認」になる |
| `--foreign-token` | 別チャネルのトークン。無い場合は `aud` を書き換えたトークンで代用する（C 方式では必須） |
| `--api <origin>` | 自動検出に加えて対象にする API のオリジン |
| `--page <path>` | 追加で巡回するパス |
| `--pattern a\|b\|...` | 認証方式の自動判別を上書きする |
| `--zap auto\|docker\|local` / `--zap-url` | ZAP の起動方法 / 起動済みの ZAP を使う |
| `--headless` | ブラウザを表示しない（ログイン済みのとき、または CI 向け） |
| `-o <dir>` | 出力先。`report.md`、`report.json`、`zap-report.html` を出力 |

終了コード: `0` 問題なし / `1` 脆弱性あり（LINE 認証の脆弱、または ZAP の High）/ `2` 実行エラー。CI にそのまま組み込めます。

`liffscan logout` で、保存したログイン状態を削除します。

## 所有確認

改ざん系のテストとアクティブスキャンを行う前に、対象オリジンの所有を確認します。

```bash
liffscan verify https://app.example.com https://api.example.com
```

表示された 1 行（`liffscan-verify=<トークン>`）を、各オリジンの `/.well-known/liffscan-verify.txt` に置いてください。`localhost`、`*.localhost`、`*.test`、`host.docker.internal` は確認を省略します。

所有確認が無いオリジンに対しては、記録した通信のパッシブ診断だけを行います。

## 動作確認用の模擬アプリ

`examples/mock_liff_app.py` は、3 つの認証方式それぞれの脆弱版と安全版を再現する模擬 LIFF アプリです。

```bash
python3 examples/mock_liff_app.py --pattern id_token          # 脆弱版
python3 examples/mock_liff_app.py --pattern exchange --secure # 安全版
liffscan scan http://localhost:9000/liff/

./examples/e2e.sh target/release/liffscan   # 6 パターンを期待値つきで検証
```

## 制限事項

- **LINE アプリ内でしか起きない挙動**（`liff.isInClient()` が true の分岐、LINE 内ブラウザ固有の処理）は外部ブラウザでは確認できません。LIFF の大半の処理は外部ブラウザでも同じように動きます。
- **ログインと 2 段階認証は本人が行います。** パスワードを自動入力する機能はありません。
- **認証方式の判別はヒューリスティックです。** トークンを独自形式に変換して送るアプリなどは「不明」になることがあります。その場合は `--pattern` と `--page` で補ってください。
- **巡回は破壊的操作を避けますが、完全な保証はできません。** ステージング環境とテスト用アカウントで実行してください。

## 開発

```bash
cargo test                  # ユニットテスト
cargo build --release
./examples/e2e.sh           # E2E（Docker と Chrome が必要）
LIFFSCAN_DEBUG=1 liffscan scan ...        # 記録した通信を表示
LIFFSCAN_DEBUG_LOGIN=1 liffscan scan ...  # ログイン待ちの状態を表示
```

## ライセンス

Apache-2.0
