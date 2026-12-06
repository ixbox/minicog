# MiniCog

[![CI](https://github.com/ixbox/minicog/actions/workflows/ci.yml/badge.svg)](https://github.com/ixbox/minicog/actions/workflows/ci.yml)

ローカル開発用の Amazon Cognito（User Pools）互換 IdP です。
同じコードを 2 通りの形で使えます。

- **サーバーとして起動する**: `php -S` で起動し、AWS SDK（PHP / JS / Python）、AWS CLI、Amplify、OIDC クライアントからエンドポイントを差し替えて使う。
- **サーバーを立てずに使う**: AWS SDK for PHP の `http_handler` に差し込み、プロセス内で Cognito API を処理する。Laravel のテストなどで使う。

JWT は RS256 で署名し、クレームは Cognito と同じ形式です。JWKS と OpenID Connect の discovery も配信するので、バックエンドの JWT 検証もそのまま通ります。

## サーバーとして起動する

```sh
composer install
composer serve            # = php -S localhost:9229 public/index.php
```

- 管理画面: <http://localhost:9229/admin>（[管理画面](#管理画面)）
- 状態（ユーザー、署名鍵、セッション）の保存先は `data/minicog.json` です。
  - このファイルを消すと初期化されます。
  - SQLite や PostgreSQL にも保存できます（[保存先](#保存先)）。
- 確認コードと一時パスワードは標準エラーのログにも出ます。

### phar で起動する

phar はリポジトリのチェックアウトも `composer install` も要らない、1 ファイルの実行形式です。
PHP 8.2 以上（openssl 拡張あり）があれば動きます。
SRP 認証を使う場合は gmp 拡張も必要です（[SRP 認証](#srp-認証)）。
[GitHub Releases](https://github.com/ixbox/minicog/releases) から最新版をダウンロードできます。

```sh
curl -fsSLO https://github.com/ixbox/minicog/releases/latest/download/minicog.phar
curl -fsSLO https://github.com/ixbox/minicog/releases/latest/download/minicog.phar.sha256
sha256sum -c minicog.phar.sha256   # macOS は shasum -a 256 -c minicog.phar.sha256

php minicog.phar          # または chmod +x して ./minicog.phar
php minicog.phar --listen 0.0.0.0:9229 --data ./minicog-data.json --config ./minicog.json
php minicog.phar --help
```

自分でビルドする場合は、`composer build-phar` を実行すると `build/minicog.phar` ができます。

| オプション | 既定値 | 説明 |
|---|---|---|
| `--listen <host:port>` | `localhost:9229` | 待ち受けるアドレス |
| `--data <file>` | `./minicog-data.json` | 状態の保存先。phar の中には書き込めないので、実行したディレクトリに作る |
| `--storage <dsn>` | なし | 保存先を SQLite / PostgreSQL などにする（`MINICOG_STORAGE` と同じ。[保存先](#保存先)） |
| `--copy-to <dsn>` | なし | 起動せずに、今の保存先のユーザー・グループ・署名鍵を `<dsn>` に写して終わる（[保存先](#保存先)） |
| `--config <file>` | なし | 設定 JSON ファイル（`MINICOG_CONFIG` と同じ） |
| `--templates <dir>` | なし | テンプレートを上書きするディレクトリ（`MINICOG_TEMPLATES_DIR` と同じ） |
| `--version` | | ビルドしたコミット（`git describe`）を表示する |

- それ以外の設定は、[環境変数](#設定)で指定します。
- `MINICOG_BASE_URL` を指定しない場合は、`--listen` のアドレスから自動で決まります。
  - そのため、ポートを変えても issuer と OAuth の URL が食い違いません。
  - `0.0.0.0` で待ち受ける場合は `localhost` になります。
- 中では PHP の組み込みサーバーを、phar 自身をルーターにして起動しています。

### Docker で起動する

```sh
docker compose up -d      # 同梱の compose.yaml を使う
# または
docker build -t minicog .
docker run -p 9229:9229 -v minicog-data:/data minicog
```

- 設定は [compose.yaml](compose.yaml) の `environment` で変更します。コメントアウトしてある項目を有効にしてください。
- 状態は `/data/minicog.json` に保存されます。ボリュームをマウントすれば、再起動してもユーザーと署名鍵が残ります。
  - イメージには pdo_sqlite と pdo_pgsql が入っているので、`MINICOG_STORAGE` で SQLite / PostgreSQL にも保存できます。
- 設定ファイルを使う場合は、ファイルをマウントして `MINICOG_CONFIG` で指定します。
- 確認コードと一時パスワードは `docker logs` で確認できます。

自分のアプリの Compose に組み込む場合の例です（minicog リポジトリを `./minicog` に置いた場合）。

```yaml
services:
  minicog:
    build: ./minicog
    ports: ["9229:9229"]
    volumes:
      - minicog-data:/data
      - ./minicog.json:/config/minicog.json:ro
    environment:
      MINICOG_CONFIG: /config/minicog.json
      MINICOG_BASE_URL: http://localhost:9229
volumes:
  minicog-data:
```

`MINICOG_BASE_URL` は issuer と OAuth エンドポイントの URL になります。
ブラウザからは `localhost:9229`、他のコンテナからは `minicog:9229` でアクセスする構成では、ホスト名の違いで issuer が一致しなくなります。
その場合は、バックエンドの JWT 検証で issuer を `MINICOG_BASE_URL` 側に合わせ、JWKS だけ `http://minicog:9229/...` から取得してください。

### 設定

環境変数で設定します。
細かい設定は `MINICOG_CONFIG` で JSON ファイルを指定します（[minicog.example.json](minicog.example.json)）。

| 環境変数 | 既定値 | 説明 |
|---|---|---|
| `MINICOG_CONFIG` | なし | 設定 JSON ファイル |
| `MINICOG_DATA_FILE` | `data/minicog.json` | 状態の保存先（JSON ファイル） |
| `MINICOG_STORAGE` | なし | 保存先の DSN。指定すると `MINICOG_DATA_FILE` より優先する（[保存先](#保存先)） |
| `MINICOG_DB_USER` / `MINICOG_DB_PASSWORD` | なし | PostgreSQL の認証情報（DSN に書いてもよい） |
| `MINICOG_USER_POOL_ID` | `ap-northeast-1_minicog` | ユーザープール ID。一致しない `UserPoolId` は `ResourceNotFoundException` になる |
| `MINICOG_BASE_URL` | `http://localhost:9229` | issuer と OAuth エンドポイントの URL の元になる |
| `MINICOG_ISSUER` | `{baseUrl}/{userPoolId}` | JWT の `iss` を上書きする |
| `MINICOG_FIXED_CODE` | ランダム 6 桁 | 確認コードを固定する（E2E テスト向け） |
| `MINICOG_TEMPLATES_DIR` | なし | 同梱の Twig テンプレートを上書きするディレクトリ（[画面の差し替え](#画面の差し替え)） |
| `MINICOG_SRP` | gmp 拡張があれば有効 | `0` で SRP 認証（`USER_SRP_AUTH`）を無効、`1` で明示的に有効にする（[SRP 認証](#srp-認証)） |
| `MINICOG_SRP_REQUIRED` | なし | `1` にすると、gmp 拡張がないときに起動を失敗させる |
| `MINICOG_CORS_ORIGINS` | すべて許可 | CORS で許可するオリジンをカンマ区切りで指定する（例: `https://app.example.com`）。`*` はすべて許可 |
| `MINICOG_LOG_CODES` | `1` | `0` にすると、確認コードと一時パスワードをログに出さない |
| `MINICOG_PROFILE` | `local` | `production` にすると、堅牢な既定値に切り替え、必要な設定が欠けていれば起動を止める（[本番で使う](#本番で使う)） |
| `MINICOG_ADMIN_ACCESS_KEY_ID` / `MINICOG_ADMIN_SECRET_ACCESS_KEY` | なし | 指定すると、管理系の Cognito API（`Admin*`、`ListUsers` など）に SigV4 の署名を必須にする |
| `MINICOG_SIGNING_KEY_FILE` | なし | トークンの署名鍵（RSA の秘密鍵の PEM ファイル）。`MINICOG_SIGNING_KEY` で PEM を直接渡してもよい |
| `MINICOG_PREVIOUS_SIGNING_KEY_FILE` | なし | 鍵のローテーション中に、検証用として JWKS に残す前の鍵（公開鍵でもよい） |
| `MINICOG_PASSWORD_HASH` | `bcrypt` | `argon2id` にすると、パスワードを argon2id で保存する |
| `MINICOG_SIGN_IN_LOCKOUT` | `1` | `0` にすると、サインインの失敗によるロックを止める |
| `MINICOG_IP_MAX_FAILURES` | なし | 15 分間にこの回数より多く失敗した IP アドレスを `TooManyRequestsException` で弾く |
| `MINICOG_TRUSTED_PROXIES` | なし | `X-Forwarded-For` を信頼するプロキシ（IP アドレスか CIDR のカンマ区切り） |
| `MINICOG_ADMIN_UI` | `1` | `0` にすると、管理画面を無効にする |
| `MINICOG_ADMIN_GROUP` | なし | 管理画面を、このプールのグループに入っているユーザーだけに限る |
| `MINICOG_ADMIN_USERNAME` / `MINICOG_ADMIN_PASSWORD` | なし | 管理画面に Basic 認証を付ける（`MINICOG_ADMIN_GROUP` と併用した場合は `/admin/basic` から入る非常用） |
| `MINICOG_DEBUG` | なし | `1` にすると API 呼び出しをログに出す |

`clients` を設定しない場合は、どの `ClientId` も秘密鍵なしのクライアントとして受け付けます。
`clientSecret` を設定したクライアントでは `SECRET_HASH` が必須です。
`explicitAuthFlows`（`ALLOW_USER_SRP_AUTH`, `ALLOW_USER_PASSWORD_AUTH`, `ALLOW_ADMIN_USER_PASSWORD_AUTH`, `ALLOW_REFRESH_TOKEN_AUTH`）を設定したクライアントでは、列挙した認証フローだけを受け付けます。
それ以外は Cognito と同じ `InvalidParameterException`（`USER_PASSWORD_AUTH flow not enabled for this client`）になります。
設定しない場合は、すべての認証フローを受け付けます。

### 保存先

状態は既定では JSON ファイルに保存します。
`MINICOG_STORAGE`（phar では `--storage`）を指定すると、SQLite か PostgreSQL に保存します。

| `MINICOG_STORAGE` | 保存先 | 必要な拡張 |
|---|---|---|
| `file:<パス>` | JSON ファイル（`MINICOG_DATA_FILE` と同じ） | なし |
| `sqlite:<パス>` | SQLite | pdo_sqlite |
| `pgsql:host=<ホスト>;port=5432;dbname=<DB 名>` | PostgreSQL | pdo_pgsql |

- テーブルは `minicog_` で始まる名前で作ります。起動時に、まだ作っていないテーブルを自動で作ります。
- JSON ファイルは 1 プロセスでの開発向けです。複数のプロセスやコンテナで共有する場合は、SQLite か PostgreSQL を使ってください。

JSON ファイルから移す場合は、phar の `--copy-to` を使います。
ユーザー、グループと所属、署名鍵を写します。
署名鍵を写すので、発行済みのトークンは移行後も検証できます。
セッション（リフレッシュトークン）は写さないので、移行後はサインインし直しになります。
写し先にユーザーかグループがすでにある場合は、何もせずにエラーで終わります。

```sh
php minicog.phar --data ./minicog-data.json --copy-to sqlite:./minicog.db
php minicog.phar --storage sqlite:./minicog.db
```

### シード

設定ファイルの `seed` に、ユーザーとグループを書いておけます。
保存先が空（ユーザーもグループもない）のときに、起動時に投入します。
管理画面でデータを初期化すると、次のリクエストで投入し直します。
チームや CI で同じ状態から始めたいときに使います。

```json
{
  "seed": {
    "groups": [{ "name": "admins", "description": "管理者", "precedence": 1 }],
    "users": [
      { "username": "alice", "password": "password123", "attributes": { "email": "alice@example.com" }, "groups": ["admins"] },
      { "username": "bob", "password": "Temp1234!", "status": "FORCE_CHANGE_PASSWORD" }
    ]
  }
}
```

- `status` を省略すると `CONFIRMED` で作ります。`FORCE_CHANGE_PASSWORD` にすると、初回のサインインでパスワードの変更を求めます。
- `email` / `phone_number` を指定して `email_verified` / `phone_number_verified` を省略した場合は、検証済みとして作ります。
- パスワードポリシーに合わないなど、投入できない内容があれば起動を失敗させます。途中まで投入することはありません。

### 共有環境で使う

チームで共有する環境や本番では、次も設定してください。

- `MINICOG_BASE_URL` を `https://` にすると、ログイン画面と管理画面の Cookie に `Secure` を付けます。
- `MINICOG_CORS_ORIGINS` で、ブラウザから呼ぶアプリのオリジンだけを許可します。
- `MINICOG_LOG_CODES=0` で、確認コードと一時パスワードをログに出さないようにします。
- 管理画面（`/admin` 以下）は、nginx や ALB などのリバースプロキシで、社内からのアクセスだけに制限してください。
- サーバーとして起動する場合、保存先に `memory:` は使えません（リクエストのたびに状態が消えるため、起動時にエラーにします）。

### 本番で使う

`MINICOG_PROFILE=production` にすると、本番向けの既定値に切り替わります。
明示的に指定した設定は、そちらが優先されます。

| 項目 | `local`（既定） | `production` |
|---|---|---|
| 確認コード・一時パスワードのログ | 出す | 出さない |
| CORS | すべて許可 | `clients` のコールバック URL のオリジンだけ |
| パスワードハッシュ | bcrypt（コスト 4） | argon2id |
| IP 単位の失敗の上限 | なし | 15 分に 100 回 |

次が欠けていると、起動を止めます。

- `https://` のベース URL（`MINICOG_BASE_URL`）
- `clients` の定義（定義がないと、どの `ClientId` でも受け付けてしまうため）
- 管理系の Cognito API のアクセスキー（`MINICOG_ADMIN_ACCESS_KEY_ID` / `MINICOG_ADMIN_SECRET_ACCESS_KEY`）
- 署名鍵（`MINICOG_SIGNING_KEY_FILE`）
- また、確認コードを固定（`MINICOG_FIXED_CODE`）していると起動しません

構成の例です。

```sh
openssl genrsa -out /run/secrets/minicog-key.pem 2048

MINICOG_PROFILE=production \
MINICOG_BASE_URL=https://idp.example.com \
MINICOG_CONFIG=/etc/minicog/minicog.json \
MINICOG_STORAGE='pgsql:host=db;dbname=minicog' MINICOG_DB_USER=minicog MINICOG_DB_PASSWORD=... \
MINICOG_SIGNING_KEY_FILE=/run/secrets/minicog-key.pem \
MINICOG_ADMIN_ACCESS_KEY_ID=AKIA... MINICOG_ADMIN_SECRET_ACCESS_KEY=... \
MINICOG_TRUSTED_PROXIES=10.0.0.0/8 \
php minicog.phar --listen 0.0.0.0:9229
```

**管理系の Cognito API**：アクセスキーを設定すると、`Admin*`、`ListUsers`、グループ操作、`DescribeUserPool` などに SigV4 の署名を求めます。本物の Cognito で IAM の認証情報が必要な操作と同じです。バックエンドは、AWS SDK や AWS CLI にこのアクセスキーを渡すだけで使えます。署名がない、または一致しない場合のエラーも、本物の Cognito と同じです（`MissingAuthenticationTokenException`、`UnrecognizedClientException`、`InvalidSignatureException` など）。

**管理画面**：`/admin` 以下は、nginx や ALB で社内からのアクセスだけに制限してください。

```nginx
location /admin {
    allow 10.0.0.0/8;
    deny all;
    proxy_pass http://minicog:9229;
}
location / {
    proxy_pass http://minicog:9229;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

- SigV4 の署名には `Host` ヘッダーが含まれるので、プロキシでは `Host` を書き換えないでください。
- 多層防御として、アプリ側でも管理画面を守れます。
  - `MINICOG_ADMIN_GROUP` を設定すると、このプールのグループに入っているユーザーだけが管理画面を使えます。サインインには、minicog のログイン画面と組み込みのクライアント `minicog-admin` を使います。
  - `MINICOG_ADMIN_USERNAME` / `MINICOG_ADMIN_PASSWORD` で Basic 認証も付けられます。グループと併用した場合は、プールを壊したときの非常用として `/admin/basic` から入ります。
  - 管理画面を使わない場合は `MINICOG_ADMIN_UI=0` にします。

**署名鍵のローテーション**

1. 新しい鍵を `MINICOG_SIGNING_KEY_FILE` に、それまでの鍵を `MINICOG_PREVIOUS_SIGNING_KEY_FILE` にして再起動します。新しいトークンは新しい鍵で署名され、発行済みのトークンは前の鍵で検証できます。
2. トークンの有効期限（既定は 1 時間）が過ぎたら、`MINICOG_PREVIOUS_SIGNING_KEY_FILE` を外して再起動します。

`kid` は公開鍵から決まる値（RFC 7638 の thumbprint）なので、再起動しても変わりません。

**総当たり対策**：Cognito と同じく、同じユーザーで 5 回続けて失敗するとロックします。ロック時間は 1 秒から倍々に延び、最大 15 分です。ロック中は `NotAuthorizedException`（`Password attempts exceeded`）になります。リバースプロキシの後ろで動かす場合は、`MINICOG_TRUSTED_PROXIES` を設定してください。設定しないと、IP 単位の上限がプロキシのアドレスにかかってしまいます。

**パスワードハッシュの移行**：`MINICOG_PASSWORD_HASH` を変えると、パスワードでサインインした時点で、既存ユーザーのハッシュを新しい形式に作り直します。SRP だけでサインインするユーザーは、パスワードを変えるまで古い形式のままです（SRP ではパスワードを受け取らないため）。

**ログイン画面と管理画面の CSRF 対策**：別サイトからの `POST /login` と `POST /admin/*` は、`Origin` と `Sec-Fetch-Site` で判定して 403 にします。

### SRP 認証

Amplify や amazon-cognito-identity-js が既定で使う `USER_SRP_AUTH` は、PHP に gmp 拡張が入っていれば、設定なしで使えます（Docker イメージには入っています）。

- gmp 拡張がない場合は、SRP を無効にして起動します。管理画面の設定ページに理由が出ます。
- `USER_SRP_AUTH` を送ると `InvalidParameterException` になります。Amplify では `authFlowType: "USER_PASSWORD_AUTH"` を指定してください。
- 使わない場合は `MINICOG_SRP=0`（設定ファイルでは `"srp": { "enabled": false }`）を指定します。
- `MINICOG_SRP=1` で明示的に有効にしたのに gmp 拡張がない場合は、起動時のログ（phar）に警告を出します。
- gmp 拡張がないときに起動を失敗させたい場合は、`MINICOG_SRP_REQUIRED=1`（`"srp": { "required": true }`）を指定します。

SRP では、パスワードから作った verifier をユーザーごとに保存します。

- verifier を作るのは SRP が使えるときだけです。
  - パスワードを設定したとき（サインアップ、管理者によるユーザー作成、パスワード変更・リセット）に作ります。
  - SRP を有効にする前に作ったユーザーは、パスワードでサインイン（`USER_PASSWORD_AUTH` やログイン画面）に一度成功したときに作ります。
  - それまでの `USER_SRP_AUTH` は、理由を書いた `NotAuthorizedException` になります。
- SRP が無効なときにパスワードを変えると、古い verifier は消します。

### AWS CLI から使う

接続先の切り替え方は 2 通りあります。

**プロファイルを作る（おすすめ）**

`~/.aws/config` に MiniCog 用のプロファイルを追加します。

```ini
[profile minicog]
region = ap-northeast-1
services = minicog

[services minicog]
cognito_identity_provider =
  endpoint_url = http://localhost:9229
```

`~/.aws/credentials` にはダミーの認証情報を入れます。
MiniCog は署名を検証しないので、値は何でも構いません。

```ini
[minicog]
aws_access_key_id = local
aws_secret_access_key = local
```

このプロファイルは `cognito-idp` だけを MiniCog に向けます。
`services` のキーは `cognito-idp` ではなく `cognito_identity_provider` です。
キーを間違えると、エラーにならずに本物の AWS へ送信されます。
認証情報をダミーにしておけば、その場合も `UnrecognizedClientException` で失敗するだけで済みます。

```sh
export AWS_PROFILE=minicog
```

**環境変数で指定する**

```sh
export AWS_ENDPOINT_URL_COGNITO_IDENTITY_PROVIDER=http://localhost:9229
export AWS_REGION=ap-northeast-1 AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local
```

`AWS_ENDPOINT_URL` を使うと、全サービスの接続先がまとめて切り替わります。

#### よく使うコマンド

```sh
POOL=ap-northeast-1_minicog   # MINICOG_USER_POOL_ID を変えた場合はその値

# すぐにサインインできるユーザーを作る
aws cognito-idp admin-create-user --user-pool-id $POOL --username alice \
  --user-attributes Name=email,Value=alice@example.com Name=email_verified,Value=true \
  --message-action SUPPRESS
aws cognito-idp admin-set-user-password --user-pool-id $POOL --username alice \
  --password password123 --permanent

# サインインしてトークンを取得する
aws cognito-idp initiate-auth --client-id web --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters USERNAME=alice,PASSWORD=password123

# アクセストークンを変数に取り、本人の情報を取得する
ACCESS=$(aws cognito-idp initiate-auth --client-id web --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters USERNAME=alice,PASSWORD=password123 \
  --query AuthenticationResult.AccessToken --output text)
aws cognito-idp get-user --access-token "$ACCESS"

# リフレッシュトークンで更新する
REFRESH=$(aws cognito-idp initiate-auth --client-id web --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters USERNAME=alice,PASSWORD=password123 \
  --query AuthenticationResult.RefreshToken --output text)
aws cognito-idp initiate-auth --client-id web --auth-flow REFRESH_TOKEN_AUTH \
  --auth-parameters REFRESH_TOKEN="$REFRESH"
```

```sh
# サインアップして確認する（コードはサーバーのログと管理画面に出る）
aws cognito-idp sign-up --client-id web --username bob --password password123 \
  --user-attributes Name=email,Value=bob@example.com
aws cognito-idp confirm-sign-up --client-id web --username bob --confirmation-code 123456

# 一時パスワードでユーザーを作り、初回サインインで新しいパスワードを設定する
aws cognito-idp admin-create-user --user-pool-id $POOL --username carol \
  --temporary-password 'Temp1234!' --message-action SUPPRESS
SESSION=$(aws cognito-idp initiate-auth --client-id web --auth-flow USER_PASSWORD_AUTH \
  --auth-parameters 'USERNAME=carol,PASSWORD=Temp1234!' --query Session --output text)
aws cognito-idp respond-to-auth-challenge --client-id web \
  --challenge-name NEW_PASSWORD_REQUIRED --session "$SESSION" \
  --challenge-responses USERNAME=carol,NEW_PASSWORD=newpassword1
```

```sh
# グループとユーザーの検索
aws cognito-idp create-group --user-pool-id $POOL --group-name admins
aws cognito-idp admin-add-user-to-group --user-pool-id $POOL --username alice --group-name admins
aws cognito-idp list-users --user-pool-id $POOL --filter 'email ^= "alice"'
aws cognito-idp list-users-in-group --user-pool-id $POOL --group-name admins
aws cognito-idp admin-delete-user --user-pool-id $POOL --username bob
```

- `clients` を設定していない場合、`--client-id` には任意の文字列を指定できます。
- `clientSecret` を設定したクライアントでは、`SECRET_HASH`（`base64(HMAC-SHA256(secret, username + clientId))`）を `--auth-parameters` に加える必要があります。
- 対応していないオペレーションを呼ぶと `UnknownOperationException` が返ります。

### 各クライアントからの接続

```js
// AWS SDK for JavaScript v3
new CognitoIdentityProviderClient({
  region: "ap-northeast-1",
  endpoint: "http://localhost:9229",
  credentials: { accessKeyId: "local", secretAccessKey: "local" },
});
```

```js
// Amplify v6
Amplify.configure({
  Auth: { Cognito: { userPoolId: "ap-northeast-1_minicog", userPoolClientId: "web", userPoolEndpoint: "http://localhost:9229" } },
});
// gmp 拡張があれば、既定の SRP（USER_SRP_AUTH）のまま使える
await signIn({ username, password });
// SRP を有効にしていない場合は USER_PASSWORD_AUTH を指定する
await signIn({ username, password, options: { authFlowType: "USER_PASSWORD_AUTH" } });
```

### JWT の検証

- JWKS: `http://localhost:9229/{userPoolId}/.well-known/jwks.json`
- Discovery: `http://localhost:9229/{userPoolId}/.well-known/openid-configuration`

`aws-jwt-verify` の `CognitoJwtVerifier` は issuer を `https://cognito-idp...amazonaws.com/...` に固定しています。
そのため MiniCog のトークンには `JwtRsaVerifier` を使ってください。
また `aws-jwt-verify` は https からしか JWKS を取得しません。
JWKS を自分で取得して `cacheJwks()` で渡してください。

```js
const verifier = JwtRsaVerifier.create({
  issuer: "http://localhost:9229/ap-northeast-1_minicog",
  jwksUri: "http://localhost:9229/ap-northeast-1_minicog/.well-known/jwks.json",
  audience: null,
});
verifier.cacheJwks(await (await fetch(verifier.jwksUri)).json());
```

## サーバーを立てずに使う（AWS SDK for PHP）

```php
use Aws\CognitoIdentityProvider\CognitoIdentityProviderClient;
use MiniCog\MiniCog;

$minicog = MiniCog::create([
    'userPoolId' => 'ap-northeast-1_example',
    'fixedCode' => '123456',
    // 'dataFile' => storage_path('minicog.json'),  // 省略時はメモリ上
    // 'storage' => 'sqlite:' . storage_path('minicog.db'),  // SQLite / PostgreSQL に保存する場合（保存先）
]);
$minicog->createConfirmedUser('alice', 'password123', ['email' => 'alice@example.com']);

$client = new CognitoIdentityProviderClient([
    'region' => 'ap-northeast-1',
    'version' => 'latest',
    'credentials' => false,
    'http_handler' => $minicog->httpHandler(),
]);
```

SDK はリクエストのシリアライズとレスポンスの解析を本物と同じ経路で行います。
エラーは `CognitoIdentityProviderException` として投げられ、`getAwsErrorCode()` で `NotAuthorizedException` などの例外名を取れます。
`dataFile`（または `storage`）を `php -S` のサーバーと同じ保存先にすれば、ユーザーと署名鍵を共有できます。

Laravel の場合は、サービスプロバイダでクライアントの生成を差し替えます。

```php
// AppServiceProvider::register()
if ($this->app->environment('local', 'testing')) {
    $this->app->singleton(MiniCog::class, fn () => MiniCog::create([
        'userPoolId' => config('services.cognito.user_pool_id'),
    ]));
    $this->app->singleton(CognitoIdentityProviderClient::class, fn ($app) => new CognitoIdentityProviderClient([
        'region' => config('services.cognito.region'),
        'version' => 'latest',
        'credentials' => false,
        'http_handler' => $app->make(MiniCog::class)->httpHandler(),
    ]));
}
```

## PSR-15 のハンドラとして使う

`MiniCog` は PSR-15 の `RequestHandlerInterface` を実装しています。
PSR-7 のサーバーリクエストを渡せば、任意の PSR-15 ランナーやミドルウェアと組み合わせられます。

```php
$minicog = MiniCog::create(['userPoolId' => 'ap-northeast-1_example']);
$response = $minicog->handle($serverRequest);   // ResponseInterface
```

- `handle()` は `ServerRequestInterface` だけでなく、素の `RequestInterface` も受け付けます（引数の反変）。
  - AWS SDK の `http_handler` から来るリクエストがこれにあたります。
- 中は次の順に PSR-15 のミドルウェアを通っています。どれも `MiniCog\Http\Middleware` にあり、単体でも使えます。
  1. `CorsMiddleware`: CORS ヘッダーの付与と、プリフライトへの 204
  2. `ErrorHandlerMiddleware`: 想定外の例外をログに出し、500 の JSON にする
  3. `ParseRequestMiddleware`: 未解析のクエリ・Cookie・フォームを解析する
- 既存のアプリにミドルウェアとして差し込む形には対応していません。
  - MiniCog のルートは `/`、`/login`、`/logout` などルート直下にあり、アプリ側のルートとぶつかるためです。

## 対応している API

| 分類 | オペレーション |
|---|---|
| 認証 | `InitiateAuth`（`USER_SRP_AUTH`※, `USER_PASSWORD_AUTH`, `REFRESH_TOKEN_AUTH`）、`AdminInitiateAuth`（`USER_SRP_AUTH`※, `ADMIN_USER_PASSWORD_AUTH`, `ADMIN_NO_SRP_AUTH`, `REFRESH_TOKEN_AUTH`）、`RespondToAuthChallenge` / `AdminRespondToAuthChallenge`（`PASSWORD_VERIFIER`※, `NEW_PASSWORD_REQUIRED`） |
| サインアップ | `SignUp`, `ConfirmSignUp`, `ResendConfirmationCode`, `ForgotPassword`, `ConfirmForgotPassword` |
| 本人操作 | `GetUser`, `UpdateUserAttributes`, `GetUserAttributeVerificationCode`, `VerifyUserAttribute`, `DeleteUserAttributes`, `ChangePassword`, `DeleteUser`, `GlobalSignOut`, `RevokeToken` |
| Admin（ユーザー） | `AdminCreateUser`, `AdminGetUser`, `AdminDeleteUser`, `AdminConfirmSignUp`, `AdminSetUserPassword`, `AdminResetUserPassword`, `AdminUpdateUserAttributes`, `AdminDeleteUserAttributes`, `AdminDisableUser`, `AdminEnableUser`, `AdminUserGlobalSignOut`, `ListUsers`（`Filter` と `PaginationToken` に対応） |
| Admin（グループ） | `CreateGroup`, `GetGroup`, `DeleteGroup`, `ListGroups`, `AdminAddUserToGroup`, `AdminRemoveUserFromGroup`, `AdminListGroupsForUser`, `ListUsersInGroup` |
| プール | `DescribeUserPool`, `DescribeUserPoolClient` |

※ [SRP 認証](#srp-認証)を有効にした場合のみ。

所属グループはトークンの `cognito:groups` クレームに入ります。
`GlobalSignOut` と `RevokeToken` を呼ぶと、同じセッションから発行したアクセストークンも無効になります。

### OAuth 2.0 / OIDC（マネージドログインの最小実装）

| エンドポイント | 内容 |
|---|---|
| `GET /oauth2/authorize` | ログインフォーム。`response_type=code`（PKCE 対応）と `token` に対応。初回ログイン時の新パスワード設定もできる |
| `POST /oauth2/token` | `authorization_code`, `refresh_token`, `client_credentials`。クライアント認証は Basic と POST の両方 |
| `GET /oauth2/userInfo` | |
| `POST /oauth2/revoke` | |
| `GET /logout` | `logout_uri` へのリダイレクト、または `redirect_uri` を付けての再ログイン |

### 管理画面

`/admin` で開きます。サーバーとして起動したとき（`php -S`、phar、Docker）だけ使えます。

| 画面 | できること |
|---|---|
| ユーザー | 一覧（ステータス、グループ、未使用の確認コード）、作成。詳細画面で、属性の追加・編集・削除、パスワードの設定（恒久 / 一時）、有効・無効の切り替え、確認、全セッションのサインアウト、グループへの追加、削除 |
| グループ | 一覧、作成（説明、優先度）、メンバーの追加・削除、削除 |
| トークン | 選んだユーザーのトークンをパスワードなしで発行する（クライアントとスコープを指定）。JWT を貼り付けて、デコードと署名・期限の検証をする |
| 設定 | ユーザープール、パスワードポリシー、エンドポイント、クライアントの設定の表示。データの初期化（署名鍵を作り直すかどうかを選べる） |

- 画面遷移と操作は htmx（`hx-boost`）で非同期に行います。
- 見た目は Pico CSS です。htmx と Pico は `assets/` に同梱しているので、オフラインや phar でも CDN なしで動きます。
- 日時はブラウザのタイムゾーンで表示します。

### 画面の差し替え

管理画面とログイン画面は Twig で描画しています。
テンプレートは `templates/` にあります。

| ファイル | 画面 |
|---|---|
| `layout.html.twig` | 共通レイアウト（`title`、`head`、`body_attributes`、`body` ブロック） |
| `login.html.twig` | ログイン画面 |
| `error.html.twig` | エラー画面 |
| `signed_out.html.twig` | サインアウト完了 |
| `admin/*.html.twig` | 管理画面（`_` で始まるものは部品や htmx のフラグメント） |

ログイン画面を自分のアプリの見た目に合わせたい場合は、`MINICOG_TEMPLATES_DIR`（インプロセスで使う場合は `templatesDir`）にディレクトリを指定します。
そこに同じ名前のファイルを置くと、同梱のテンプレートより優先されます。
置かなかったテンプレートは同梱のものが使われます。
同梱の `layout.html.twig` を継承することもできます。
各テンプレートが受け取る変数は、ファイル先頭のコメントに書いてあります。
全テンプレートで `config`（`MiniCog\Config`）と `srp`（`MiniCog\Srp\SrpStatus`）を参照できます。

### 未対応

- MFA、カスタム認証チャレンジ、デバイスの記憶（`DEVICE_SRP_AUTH`）、Lambda トリガー
- 複数のユーザープール
- ソーシャル IdP や SAML のフェデレーション

## テスト

```sh
composer test

# 保存先を SQLite / PostgreSQL にして全テストを流す
MINICOG_TEST_STORAGE='sqlite::memory:' composer test
MINICOG_TEST_STORAGE='pgsql:host=127.0.0.1;dbname=minicog_test;user=minicog;password=minicog' composer test

# Storage の契約テストに PostgreSQL も加える（テストのたびに中身を消すので、テスト専用の DB を指定する）
MINICOG_TEST_PGSQL_DSN='pgsql:host=127.0.0.1;dbname=minicog_test;user=minicog;password=minicog' composer test
```

GitHub Actions（[.github/workflows/ci.yml](.github/workflows/ci.yml)）では、main への push と pull request のたびに次を実行します。

- PHP 8.2 / 8.3 / 8.4 / 8.5 でのテスト（gmp 拡張あり）と、PHP 8.4 での gmp 拡張なしのテスト（SRP のテストはスキップ）
  - Storage の契約テストは、JSON ファイル・メモリ・SQLite・PostgreSQL（サービスコンテナ）で流す
  - PHP 8.4 では、保存先を SQLite と PostgreSQL にして全テストも流す
- PHP 8.2 での phar のビルドと、起動して AWS CLI でサインアップからサインインまで通すスモークテスト（phar は成果物として保存）
  - あわせて、amazon-cognito-identity-js から `USER_SRP_AUTH` でサインインする（[tests/e2e/srp-login.cjs](tests/e2e/srp-login.cjs)）
- Docker イメージのビルドと、gmp・pdo_sqlite・pdo_pgsql 拡張、ヘルスチェック・管理画面・OIDC discovery のスモークテスト

SRP の計算は、amazon-cognito-identity-js で作ったテストベクタ（[tests/fixtures/srp.json](tests/fixtures/srp.json)）と突き合わせています。
作り直す場合は [tests/fixtures/generate-srp-fixture.cjs](tests/fixtures/generate-srp-fixture.cjs) の手順に従います。

### リリース

`v` で始まるタグを push すると、上の CI がすべて通ったあとに GitHub Releases を作り、`minicog.phar` と `minicog.phar.sha256` を添付します。

```sh
git tag v0.1.0
git push origin v0.1.0
```

- phar の `--version` がタグ名と一致しない場合は、リリースせずに失敗します。
- `v1.0.0-rc.1` のようにハイフンを含むタグは、プレリリースになります。
- リリースノートは、前のタグからの変更をもとに GitHub が生成します。
