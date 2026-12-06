<?php

namespace MiniCog\Storage;

/**
 * 保存先の指定（DSN）から Storage を作る。
 *
 *   file:<パス>                       JSON ファイル（FileStorage）
 *   memory:                           プロセス内メモリ（MemoryStorage）
 *   sqlite:<パス>                     SQLite（PdoStorage）
 *   pgsql:host=...;dbname=...         PostgreSQL（PdoStorage）。PDO の DSN そのもの
 */
final class StorageFactory
{
    public static function fromDsn(string $dsn, ?string $user = null, ?string $password = null): Storage
    {
        return match (true) {
            $dsn === 'memory:' => new MemoryStorage(),
            str_starts_with($dsn, 'file:') => new FileStorage(substr($dsn, strlen('file:'))),
            str_starts_with($dsn, 'sqlite:'), str_starts_with($dsn, 'pgsql:') => PdoStorage::connect($dsn, $user, $password),
            default => throw new \InvalidArgumentException(
                "Unsupported storage: $dsn (file:<path>, memory:, sqlite:<path>, pgsql:host=...;dbname=...)",
            ),
        };
    }

    /**
     * 環境変数から作る（サーバー用。memory: は拒否する）。
     *
     *   MINICOG_STORAGE      保存先の DSN（指定すると MINICOG_DATA_FILE より優先）
     *   MINICOG_DATA_FILE    JSON ファイルの保存先（file:<パス> と同じ）
     *   MINICOG_DB_USER / MINICOG_DB_PASSWORD  PostgreSQL の認証情報（DSN に書いてもよい）
     */
    public static function fromEnv(string $defaultDataFile): Storage
    {
        $dsn = self::dsnFromEnv($defaultDataFile);
        // サーバー（php -S など）ではリクエストごとに生成し直すので、メモリに置くと毎回消える
        if ($dsn === 'memory:') {
            throw new \InvalidArgumentException(
                'MINICOG_STORAGE=memory: cannot be used with the server because state is lost on every request. '
                . 'Use file:<path>, sqlite:<path> or pgsql:host=...;dbname=... (memory: is for in-process use only).',
            );
        }

        return self::fromDsn($dsn, self::env('MINICOG_DB_USER'), self::env('MINICOG_DB_PASSWORD'));
    }

    public static function dsnFromEnv(string $defaultDataFile): string
    {
        return self::env('MINICOG_STORAGE') ?? 'file:' . (self::env('MINICOG_DATA_FILE') ?? $defaultDataFile);
    }

    /**
     * 表示用に、DSN からパスワードを伏せる。
     */
    public static function redact(string $dsn): string
    {
        return preg_replace('/(password=)[^;]*/i', '$1***', $dsn);
    }

    private static function env(string $name): ?string
    {
        $value = getenv($name);

        return $value === false || $value === '' ? null : $value;
    }
}
