# jusnity-error-path-lab-litellm

2026年4月20日（UTC）に開発元がGitHubで公開したセキュリティアドバイザリ「[SQL injection in Proxy API key verification](https://github.com/BerriAI/litellm/security/advisories/GHSA-r75f-5x8p-qvmc)」（GHSA-r75f-5x8p-qvmc、CVE-2026-42208）で公表された構造を学ぶ、非公式の学習用リポジトリです。公表されたのは、**APIキーの確認で使うDBの問い合わせに呼び出し側の値が文字列のまま混ざり、認証されていない要求がエラー処理の経路を通ってその問い合わせに届く**という構造です。これを自作の最小アプリに置き換え、ローカル環境（`127.0.0.1`）だけで確認と修正の演習ができます。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[認証失敗時のエラー処理経路｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/error-path-lab-litellm/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。LiteLLMの開発元であるBerriAIとは非提携で、認定・公式の関係はありません。製品のコードは一切使っておらず、教材用に自作した小さな中継ゲートウェイ（FastAPI＋PostgreSQL＋架空の上流）だけで構造を学びます。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した構成で置き換えています。製品のAPIパス・関数名・テーブル名は使っていません。
> - 本件は製品の脆弱性の公表で、特定の企業の被害の公表ではありません。一方で、CISAは2026年5月8日に本件を「悪用が確認された脆弱性の一覧（KEV）」に追加しています。製品を使っている場合は、開発元の案内に従って修正版へ更新してください。
> - このラボの検査は、引用符を1つ含む固定の検査用キーを送り、応答と記録を見るだけです。データを取り出す値や、実在の製品に対する攻撃コードは含みません。
> - 第三者が管理するシステムや、実在の製品の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報（実データ）を投入しないでください。
> - 教材用のデモ資格情報（固定キー・固定DBパスワード）を含む、意図的に脆弱性を残した環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0未満では、`127.0.0.1`にバインドした公開ポートへ同じL2セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [SQL injection in Proxy API key verification（GHSA-r75f-5x8p-qvmc）](https://github.com/BerriAI/litellm/security/advisories/GHSA-r75f-5x8p-qvmc) | 開発元の公式リポジトリ | 2026年4月20日 |
| [LiteLLM has SQL Injection in Proxy API key verification](https://github.com/advisories/GHSA-r75f-5x8p-qvmc) | GitHub Advisory Database | 2026年4月24日 |
| [Security Update: CVE-2026-42208 in LiteLLM Proxy](https://docs.litellm.ai/blog/cve-2026-42208-litellm-proxy-sql-injection) | 開発元の公式ブログ | 2026年4月29日 |
| [CVE-2026-42208](https://www.cve.org/CVERecord?id=CVE-2026-42208) | CVE（採番はGitHub） | 2026年5月8日 |
| [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-42208) | CISA | 2026年5月8日（追加日） |

影響を受ける版は1.81.16以上1.83.7未満で、修正版は1.83.7です。すぐに更新できない場合の回避策として、開発元は `general_settings` の `disable_error_logs: true` を示しています。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。修正例は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱性のある構成（`app/`・`db/`・`upstream/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の中継ゲートウェイ | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の確認スクリプト | 修正前の構成で、4つの観点の欠陥があることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な検査用キーが401で拒否されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では検査用キーがDBエラーを起こすため**失敗（非0終了）します**。修正後に、正常系を保ったまま検査用キーを401で拒否できていれば成功します。基本仕様チェックは外部からのHTTPだけで2点を確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層の修正例の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は[Jusnity会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。構造と実測の概要・1層目の修正は[解説記事](https://jusnity.shian.space/blog/error-path-lab-litellm/)にまとめています。**

## 構成図（`main` ブランチ）

```text
[クライアント（Authorization: Bearer key-...）]
   │  ホスト公開は 127.0.0.1:48060 のみ
   ▼
[api（FastAPI）] ──▶ [upstream（架空の上流。外部へは通信しない）]
   │  主経路：key- で始まるか確かめ、SHA-256 に替えてから lookup_key() で照合する
   │  エラー経路：認証に失敗すると record_auth_failure() が記録に別名を添えるため、
   │              key- で始まらない値を、そのまま同じ lookup_key() に渡す
   ▼
[db（PostgreSQL）]
   ・lookup_key() の SQL は値を文字列に埋め込む（層1の欠陥）
   ・失敗の理由や DB エラーの文が、そのまま呼び出し側に返る（層2の欠陥）
   ・auth_error_logs とアプリのログに Authorization の値がそのまま残る（層3の欠陥）
   ・upstream_providers.credential に上流の資格情報が平文で入る（層4の欠陥）
```

### 教材のAPIとデモ用の値

| API | 必要なキー | 動き |
|---|---|---|
| `POST /v1/chat` | 登録済みのキー | 上流へ中継する。応答の `upstream_receipt` は、上流が受け取った資格情報のSHA-256の先頭16桁 |
| `POST /admin/keys`、`POST /admin/keys/{key_id}/revoke` | 管理者のキー | 利用キーの発行（生の値は発行時に一度だけ返す）と失効 |
| `PUT /admin/providers/{provider_name}/credential` | 管理者のキー | 上流の資格情報の差し替え（`provider_name` は `demo-upstream`） |
| `GET /admin/auth-failures` | 管理者のキー | 認証に失敗した要求の記録の閲覧 |
| `GET /ready` | なし | 起動の確認 |

デモ用のキーは `key-demo-app-0001`（利用者）、`key-demo-admin-0001`（管理者）、`key-demo-old-0001`（失効済み）です。上流の資格情報 `upstream-demo-credential-not-real` を含め、すべて架空の値です。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（値をSQLに混ぜない）**：開発元のアドバイザリは "A database query used during proxy API key checks mixed the caller-supplied key value into the query text instead of passing it as a separate parameter." と説明し、修正版では呼び出し側の値を常に別のパラメータとしてDBに渡すと述べています | 架空の中継ゲートウェイの `lookup_key()` が、値を文字列に埋め込んでSQLを組み立てる構成。テーブル・関数・キーの形（`key-`）は創作です |
| **エラー処理の経路**：同じアドバイザリは、細工した `Authorization` ヘッダーを送ると "through the proxy's error-handling path" でこの問い合わせに届くと述べ、回避策の `disable_error_logs: true` は認証されていない入力が届く経路をなくすと説明しています。具体的な処理の流れや関数は説明していません | 認証失敗の記録にキーの別名を添えるため、形を確かめていない値を主経路と同じ照合に渡す構成。公開されている修正前のコードを参考に単純にした、教材用の形です |
| 公式発表は、認証に失敗したときの応答の中身について何も述べていません | **層2（失敗の応答をそろえる）**：失敗の理由やDBエラーの文を呼び出し側に返す構成は教材用の創作です。エラー処理の経路そのものを安全に終わらせる、教材として足した関連対策の題材です |
| 本件のアドバイザリは、ログにキーが残るとは述べていません | **層3（記録に生のキーを残さない）**：`auth_error_logs` とアプリのログに `Authorization` の値をそのまま残す構成は教材用の創作で、教材として足した関連対策の題材です |
| アドバイザリは、DBを読まれた場合に "the credentials it manages" への不正なアクセスにつながると述べています。資格情報の保存の形（暗号化の有無）は述べていません | **層4（上流の資格情報の暗号化）**：`upstream_providers.credential` に平文で置く構成は教材用の創作です。製品が平文で保存していたという意味ではありません。教材として足した関連対策の題材です |

## 必要環境

- **OS／シェル**：macOS／Linux（Windowsの場合はWSL2）
- **Docker／Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `48060`）で変更できます（`.env` ではなくシェル環境変数でComposeとスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱性のある構成を起動して欠陥を確認する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、登録済みのキーが中継されることを確かめてから、次の4点を順に確認します。引用符を含む検査用キーで照合のSQLが壊れて500になること、失敗の理由が呼び出し側に返ること、送ったキーが記録にそのまま残ること、上流の資格情報が平文で保存されていることです。

### 2. 4つの観点を修正する

1. **層1 値をSQLに混ぜない**：利用キーの照合で、値をSQLの文字列に埋め込まず、別のパラメータとしてDBに渡すこと。主経路とエラー経路のどちらから呼ばれても同じであること。
2. **層2 失敗の応答をそろえる**：キーが送られて認証に失敗したとき、形の違い・未登録・失効・引用符入りのどれでも、同じ本文の401を返すこと。DBエラーの文やSQLを応答に出さないこと。失敗の記録に失敗しても（例：記録の表に書けない）、応答は同じ401のままであること。`Authorization` が無い要求と空のBearerも401で拒否すること。
3. **層3 記録に生のキーを残さない**：認証の失敗は今までどおり1件ずつDBに記録しつつ、DB・アプリのログ・`GET /admin/auth-failures` のどこにも `Authorization` の生の値を残さず、ハッシュか伏せ字だけにすること。
4. **層4 上流の資格情報の暗号化**：上流の資格情報をDBに平文で置かず、改ざんを検知できる認証付きの暗号で暗号化して保存し、中継するときだけ復号すること。復号の鍵をDBに置かないこと。初期登録の値と、管理者が差し替えた値の両方が対象です。

### 3. 基本仕様チェックで確かめる

修正したら、DBごと作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

- **正常系**：登録済みのキーの中継、キーの発行と失効、失敗の記録が従来どおり動くこと。未ログイン・空のBearer・誤ったキー・失効したキーが401で拒否されること。
- **代表的な検査**：引用符を含む検査用キーが、DBエラーを起こさず401で拒否されること。

修正前の `main` では代表的な検査で失敗します。4つの観点の多層の検証と多層の修正例は、[Jusnity会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## この教材で扱わないこと

- アプリ用のDBロール（`relay_app`）はテーブルの所有者ではありませんが、利用キーのハッシュ・失敗の記録・上流の資格情報の列を読めます。読める列をさらに絞る設計は扱いません。
- 要求の回数制限、記録の保存期間、TLS終端、キーの有効期限は実装していません。実運用では別に設計してください。

## 関連リンク（Jusnity）

- 解説記事：[認証失敗時のエラー処理経路｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/error-path-lab-litellm/)
- 実践演習の例題：[Jusnityの例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
