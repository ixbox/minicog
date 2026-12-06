<?php

/**
 * 組み込みサーバー用のフロントコントローラー。
 *
 *   php -S localhost:9229 public/index.php
 *
 * 環境変数:
 *   MINICOG_CONFIG        設定 JSON ファイル（minicog.example.json 参照）
 *   MINICOG_STORAGE       保存先（file:<パス>、sqlite:<パス>、pgsql:host=...;dbname=...）。指定すると MINICOG_DATA_FILE より優先
 *   MINICOG_DATA_FILE     状態を保存する JSON ファイル（既定: data/minicog.json）
 *   MINICOG_DB_USER       PostgreSQL のユーザー（MINICOG_DB_PASSWORD も）
 *   MINICOG_USER_POOL_ID  ユーザープール ID（既定: ap-northeast-1_minicog）
 *   MINICOG_BASE_URL      外部から見たベース URL（既定: http://localhost:9229）
 *   MINICOG_ISSUER        JWT の iss を上書きする
 *   MINICOG_FIXED_CODE    確認コードを固定する（例: 123456）
 *   MINICOG_TEMPLATES_DIR 同梱の Twig テンプレートを上書きするディレクトリ
 *   MINICOG_SRP           0 で SRP 認証（USER_SRP_AUTH）を無効にする（既定は ext-gmp があれば有効）
 *   MINICOG_SRP_REQUIRED  1 なら ext-gmp がないときにエラーにする
 *   MINICOG_CORS_ORIGINS  CORS で許可するオリジン（カンマ区切り。既定はすべて許可）
 *   MINICOG_LOG_CODES     0 で確認コードと一時パスワードをログに出さない
 *   MINICOG_PROFILE       production で本番向けの既定値にし、必要な設定が欠けていれば止める
 *   MINICOG_ADMIN_ACCESS_KEY_ID / MINICOG_ADMIN_SECRET_ACCESS_KEY  管理系の Cognito API に SigV4 を必須にする
 *   MINICOG_SIGNING_KEY_FILE / MINICOG_SIGNING_KEY / MINICOG_PREVIOUS_SIGNING_KEY_FILE  署名鍵
 *   MINICOG_PASSWORD_HASH bcrypt（既定）か argon2id
 *   MINICOG_SIGN_IN_LOCKOUT / MINICOG_IP_MAX_FAILURES / MINICOG_TRUSTED_PROXIES  総当たり対策
 *   MINICOG_ADMIN_UI / MINICOG_ADMIN_GROUP / MINICOG_ADMIN_USERNAME / MINICOG_ADMIN_PASSWORD  管理画面
 *   MINICOG_DEBUG         1 でデバッグログを出す
 */

require __DIR__ . '/../vendor/autoload.php';

use GuzzleHttp\Psr7\ServerRequest;
use MiniCog\Config;
use MiniCog\MiniCog;
use MiniCog\NanoLogger;
use MiniCog\Storage\StorageFactory;

$logger = new NanoLogger((bool) getenv('MINICOG_DEBUG'));
try {
    $minicog = new MiniCog(
        Config::fromEnv(),
        StorageFactory::fromEnv(__DIR__ . '/../data/minicog.json'),
        $logger,
    );
} catch (Throwable $e) {
    // 設定や保存先の誤り。理由をログとレスポンスに出して止める
    $logger->error('[MiniCog] Cannot start: ' . $e->getMessage());
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'MiniCog cannot start: ' . $e->getMessage() . "\n";

    return;
}

$response = $minicog->handle(ServerRequest::fromGlobals());

http_response_code($response->getStatusCode());
foreach ($response->getHeaders() as $name => $values) {
    foreach ($values as $value) {
        header("$name: $value", false);
    }
}
echo $response->getBody();
