#!/usr/bin/env php
<?php

/*
 * minicog.phar のスタブ。
 *
 * - CLI で実行されたら、この phar 自身をルーターにして PHP の組み込みサーバーを起動する
 * - 組み込みサーバー（cli-server）から呼ばれたら、phar 内の public/index.php を実行する
 */

if (PHP_SAPI === 'cli-server') {
    require 'phar://' . __FILE__ . '/public/index.php';

    return;
}

$version = '@version@';
$usage = <<<'TXT'
    Usage: php minicog.phar [options]

    Options:
      --listen <host:port>   待ち受けるアドレス（既定: localhost:9229）
      --data <file>          状態を保存する JSON ファイル（既定: ./minicog-data.json）
      --storage <dsn>        保存先（MINICOG_STORAGE と同じ。sqlite:<パス>、pgsql:host=...;dbname=... など）
      --copy-to <dsn>        起動せずに、今の保存先のユーザー・グループ・署名鍵を <dsn> に写して終わる
                             （例: --data ./minicog-data.json --copy-to sqlite:./minicog.db）
      --config <file>        設定 JSON ファイル（MINICOG_CONFIG と同じ）
      --templates <dir>      Twig テンプレートを上書きするディレクトリ（MINICOG_TEMPLATES_DIR と同じ）
      -h, --help             このヘルプを表示する
      --version              バージョンを表示する

    そのほかの設定は環境変数で指定します（MINICOG_USER_POOL_ID, MINICOG_BASE_URL,
    MINICOG_ISSUER, MINICOG_FIXED_CODE, MINICOG_SRP, MINICOG_SRP_REQUIRED, MINICOG_CORS_ORIGINS,
    MINICOG_LOG_CODES, MINICOG_DB_USER, MINICOG_DB_PASSWORD, MINICOG_PROFILE,
    MINICOG_ADMIN_ACCESS_KEY_ID, MINICOG_ADMIN_SECRET_ACCESS_KEY, MINICOG_SIGNING_KEY_FILE,
    MINICOG_PREVIOUS_SIGNING_KEY_FILE, MINICOG_PASSWORD_HASH, MINICOG_SIGN_IN_LOCKOUT,
    MINICOG_IP_MAX_FAILURES, MINICOG_TRUSTED_PROXIES, MINICOG_ADMIN_UI, MINICOG_ADMIN_GROUP,
    MINICOG_ADMIN_USERNAME, MINICOG_ADMIN_PASSWORD, MINICOG_DEBUG）。README の「設定」を参照。

    TXT;

$options = getopt('h', ['listen:', 'data:', 'storage:', 'copy-to:', 'config:', 'templates:', 'help', 'version'], $restIndex);
if ($restIndex < $argc) {
    fwrite(STDERR, "Unknown argument: {$argv[$restIndex]}\n\n$usage");
    exit(2);
}
if (isset($options['h']) || isset($options['help'])) {
    echo $usage;
    exit(0);
}
if (isset($options['version'])) {
    echo "MiniCog $version\n";
    exit(0);
}

$absolute = static function (string $path): string {
    return preg_match('#^(/|[A-Za-z]:[\\\\/])#', $path) ? $path : getcwd() . DIRECTORY_SEPARATOR . $path;
};
$env = static function (string $name): ?string {
    $value = getenv($name);

    return $value === false || $value === '' ? null : $value;
};

$listen = (string) ($options['listen'] ?? 'localhost:9229');
if (!preg_match('/^(\[[0-9a-fA-F:]+\]|[^:\s]+):(\d+)$/', $listen, $m)) {
    fwrite(STDERR, "Invalid --listen: $listen (expected host:port)\n");
    exit(2);
}
[, $host, $port] = $m;

// sqlite: と file: の相対パスは、起動したディレクトリからのパスにする
$absoluteDsn = static function (?string $dsn) use ($absolute): ?string {
    return $dsn !== null && preg_match('/^(sqlite|file):(.+)$/', $dsn, $m) && $m[2] !== ':memory:'
        ? "{$m[1]}:" . $absolute($m[2])
        : $dsn;
};
$storageDsn = $absoluteDsn($options['storage'] ?? $env('MINICOG_STORAGE'));

$configFile = isset($options['config']) ? $absolute($options['config']) : $env('MINICOG_CONFIG');
$configBaseUrl = $configFile !== null && is_file($configFile)
    && isset(json_decode((string) file_get_contents($configFile), true)['baseUrl']);

$settings = [
    'MINICOG_STORAGE' => $storageDsn,
    'MINICOG_DATA_FILE' => isset($options['data']) ? $absolute($options['data']) : ($env('MINICOG_DATA_FILE') ?? $absolute('minicog-data.json')),
    'MINICOG_CONFIG' => $configFile,
    'MINICOG_TEMPLATES_DIR' => isset($options['templates']) ? $absolute($options['templates']) : $env('MINICOG_TEMPLATES_DIR'),
    // issuer や OAuth の URL が待ち受けポートと食い違わないようにする（設定ファイルに baseUrl があればそれを使う）
    'MINICOG_BASE_URL' => $env('MINICOG_BASE_URL')
        ?? ($configBaseUrl ? null : 'http://' . (in_array($host, ['0.0.0.0', '[::]'], true) ? 'localhost' : $host) . ':' . $port),
];
foreach ($settings as $name => $value) {
    if ($value !== null) {
        putenv("$name=$value");
    }
}
foreach (['MINICOG_CONFIG' => 'is_file', 'MINICOG_TEMPLATES_DIR' => 'is_dir'] as $name => $check) {
    if ($settings[$name] !== null && !$check($settings[$name])) {
        fwrite(STDERR, "Not found: {$settings[$name]} ($name)\n");
        exit(1);
    }
}

// SRP を使えるか、保存先につながるかを起動前に確かめる（組み込みサーバーも同じ PHP で動くので結果は変わらない）。
// 保存先が DB なら、ここでマイグレーションも済ませる
require 'phar://' . __FILE__ . '/vendor/autoload.php';
try {
    $srp = MiniCog\Srp\SrpStatus::fromConfig(MiniCog\Config::fromEnv());
    $srp->assertBootable();
    $storage = MiniCog\Storage\StorageFactory::fromEnv($settings['MINICOG_DATA_FILE']);
} catch (Throwable $e) {
    fwrite(STDERR, "Cannot start MiniCog: {$e->getMessage()}\n");
    exit(1);
}

if (isset($options['copy-to'])) {
    $from = MiniCog\Storage\StorageFactory::dsnFromEnv($settings['MINICOG_DATA_FILE']);
    $to = $absoluteDsn($options['copy-to']);
    try {
        $copied = MiniCog\Storage\StorageCopier::copy($storage, MiniCog\Storage\StorageFactory::fromDsn(
            $to,
            $env('MINICOG_DB_USER'),
            $env('MINICOG_DB_PASSWORD'),
        ));
    } catch (Throwable $e) {
        fwrite(STDERR, "Cannot copy storage: {$e->getMessage()}\n");
        exit(1);
    }
    fwrite(STDERR, sprintf(
        "Copied %d users, %d groups%s\n  from: %s\n  to:   %s\n",
        $copied['users'],
        $copied['groups'],
        $copied['key'] ? ' and the signing key' : '',
        MiniCog\Storage\StorageFactory::redact($from),
        MiniCog\Storage\StorageFactory::redact($to),
    ));
    exit(0);
}

// 設定全体（シードを含む）を確かめる。保存先が空ならここでシードを投入する
try {
    new MiniCog\MiniCog(MiniCog\Config::fromEnv(), $storage);
} catch (Throwable $e) {
    fwrite(STDERR, "Cannot start MiniCog: {$e->getMessage()}\n");
    exit(1);
}

$phar = realpath(__FILE__);
fwrite(STDERR, implode("\n", [
    "MiniCog $version",
    "  listen:   http://$listen",
    '  admin:    ' . MiniCog\Config::fromEnv()->url('/admin'),
    '  storage:  ' . MiniCog\Storage\StorageFactory::redact(MiniCog\Storage\StorageFactory::dsnFromEnv($settings['MINICOG_DATA_FILE'])),
    '  profile:  ' . MiniCog\Config::fromEnv()->profile,
    "  srp:      {$srp->describe()}",
    ...array_map(fn ($warning) => "  warning:  $warning", MiniCog\Config::fromEnv()->productionWarnings()),
    ...($srp->misconfigured()
        ? ['  warning:  SRP is enabled in config but ext-gmp is not loaded; USER_SRP_AUTH is disabled']
        : []),
    '',
]));

$args = ['-S', $listen, $phar];
if (function_exists('pcntl_exec')) {
    // プロセスを置き換えるので、Ctrl-C やシグナルがそのまま組み込みサーバーに届く
    pcntl_exec(PHP_BINARY, $args);
}
passthru(implode(' ', array_map('escapeshellarg', [PHP_BINARY, ...$args])), $code);
exit($code);

__HALT_COMPILER();
