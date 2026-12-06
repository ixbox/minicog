<?php

namespace MiniCog\Storage;

use MiniCog\Store\FileStore;
use MiniCog\Store\MemoryStore;

/**
 * 保存先の指定（DSN）から Storage を作る。
 *
 *   file:<パス>                       JSON ファイル（ArrayStorage + FileStore）
 *   memory:                           プロセス内メモリ（ArrayStorage + MemoryStore）
 *   sqlite:<パス>                     SQLite（PdoStorage）
 *   pgsql:host=...;dbname=...         PostgreSQL（PdoStorage）。PDO の DSN そのもの
 */
final class StorageFactory
{
    public static function fromDsn(string $dsn, ?string $user = null, ?string $password = null): Storage
    {
        return match (true) {
            $dsn === 'memory:' => new ArrayStorage(new MemoryStore()),
            str_starts_with($dsn, 'file:') => new ArrayStorage(new FileStore(substr($dsn, strlen('file:')))),
            str_starts_with($dsn, 'sqlite:'), str_starts_with($dsn, 'pgsql:') => PdoStorage::connect($dsn, $user, $password),
            default => throw new \InvalidArgumentException(
                "Unsupported storage: $dsn (file:<path>, memory:, sqlite:<path>, pgsql:host=...;dbname=...)",
            ),
        };
    }

    /**
     * 環境変数から作る。
     *
     *   MINICOG_STORAGE      保存先の DSN（指定すると MINICOG_DATA_FILE より優先）
     *   MINICOG_DATA_FILE    JSON ファイルの保存先（file:<パス> と同じ）
     *   MINICOG_DB_USER / MINICOG_DB_PASSWORD  PostgreSQL の認証情報（DSN に書いてもよい）
     */
    public static function fromEnv(string $defaultDataFile): Storage
    {
        return self::fromDsn(self::dsnFromEnv($defaultDataFile), self::env('MINICOG_DB_USER'), self::env('MINICOG_DB_PASSWORD'));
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
