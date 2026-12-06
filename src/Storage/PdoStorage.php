<?php

namespace MiniCog\Storage;

use MiniCog\Storage\Pdo\PdoEphemeralRepository;
use MiniCog\Storage\Pdo\PdoGroupRepository;
use MiniCog\Storage\Pdo\PdoKeyRepository;
use MiniCog\Storage\Pdo\PdoSchema;
use MiniCog\Storage\Pdo\PdoSessionRepository;
use MiniCog\Storage\Pdo\PdoUserRepository;
use PDO;
use PDOStatement;

/**
 * PDO で SQLite または PostgreSQL に保存する Storage。
 *
 * テーブルは minicog_ で始まる名前で作る（PdoSchema）。生成時に、未適用のマイグレーションを流す。
 * ユーザーやグループの本体は data 列に JSON で持ち、検索に使う値だけを別の列に持つ。
 *
 * トランザクションは、ほかのトランザクションと直列に実行する
 * （SQLite は BEGIN IMMEDIATE、PostgreSQL はアドバイザリロック）。
 */
final class PdoStorage implements Storage
{
    /**
     * PostgreSQL のアドバイザリロックのキー（"minicog" を表す任意の定数）。
     */
    private const PG_LOCK_KEY = 0x6D696E69636F67;

    private readonly string $driver;
    private int $depth = 0;

    private readonly PdoUserRepository $users;
    private readonly PdoGroupRepository $groups;
    private readonly PdoSessionRepository $sessions;
    private readonly PdoEphemeralRepository $challenges;
    private readonly PdoEphemeralRepository $authCodes;
    private readonly PdoEphemeralRepository $webSessions;
    private readonly PdoEphemeralRepository $throttles;
    private readonly PdoKeyRepository $keys;

    public function __construct(private readonly PDO $pdo)
    {
        $this->driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        if (!in_array($this->driver, ['sqlite', 'pgsql'], true)) {
            throw new \InvalidArgumentException("Unsupported PDO driver: {$this->driver} (sqlite or pgsql)");
        }

        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        if ($this->driver === 'sqlite') {
            $pdo->exec('PRAGMA busy_timeout = 5000');
        }

        $this->users = new PdoUserRepository($this);
        $this->groups = new PdoGroupRepository($this);
        $this->sessions = new PdoSessionRepository($this);
        $this->challenges = new PdoEphemeralRepository($this, 'challenges');
        $this->authCodes = new PdoEphemeralRepository($this, 'authCodes');
        $this->webSessions = new PdoEphemeralRepository($this, 'webSessions');
        $this->throttles = new PdoEphemeralRepository($this, 'throttles');
        $this->keys = new PdoKeyRepository($this);

        // php -S ではリクエストごとに生成されるので、最新なら書き込みロックを取らない
        if (!PdoSchema::isCurrent($this)) {
            $this->transaction(fn () => PdoSchema::migrate($this));
        }
    }

    /**
     * DSN から作る。sqlite:<ファイル> または pgsql:host=...;dbname=...（PDO の DSN）。
     */
    public static function connect(string $dsn, ?string $user = null, ?string $password = null): self
    {
        if (str_starts_with($dsn, 'sqlite:')) {
            $path = substr($dsn, strlen('sqlite:'));
            if ($path !== '' && $path !== ':memory:' && !str_starts_with($path, 'file:')) {
                $dir = dirname($path);
                if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) {
                    throw new \RuntimeException("Cannot create directory: $dir");
                }
            }
            $pdo = new PDO($dsn);
            if ($path !== ':memory:') {
                $pdo->exec('PRAGMA journal_mode = WAL');
            }

            return new self($pdo);
        }

        return new self(new PDO($dsn, $user, $password));
    }

    public function driver(): string
    {
        return $this->driver;
    }

    public function users(): UserRepository
    {
        return $this->users;
    }

    public function groups(): GroupRepository
    {
        return $this->groups;
    }

    public function sessions(): SessionRepository
    {
        return $this->sessions;
    }

    public function challenges(): EphemeralRepository
    {
        return $this->challenges;
    }

    public function authCodes(): EphemeralRepository
    {
        return $this->authCodes;
    }

    public function webSessions(): EphemeralRepository
    {
        return $this->webSessions;
    }

    public function throttles(): EphemeralRepository
    {
        return $this->throttles;
    }

    public function keys(): KeyRepository
    {
        return $this->keys;
    }

    public function transaction(callable $fn): mixed
    {
        if ($this->depth > 0) {
            return $fn();
        }

        if ($this->driver === 'sqlite') {
            // 読んでから書く処理が多いので、最初から書き込みロックを取る
            $this->pdo->exec('BEGIN IMMEDIATE');
        } else {
            $this->pdo->exec('BEGIN');
            $this->pdo->exec('SELECT pg_advisory_xact_lock(' . self::PG_LOCK_KEY . ')');
        }

        $this->depth++;
        try {
            $result = $fn();
            $this->pdo->exec('COMMIT');

            return $result;
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        } finally {
            $this->depth--;
        }
    }

    public function clear(bool $keys = false): void
    {
        $this->transaction(function () use ($keys) {
            $tables = ['minicog_users', 'minicog_user_attributes', 'minicog_groups', 'minicog_group_members', 'minicog_sessions', 'minicog_ephemeral'];
            if ($keys) {
                $tables[] = 'minicog_keys';
            }
            foreach ($tables as $table) {
                $this->pdo->exec("DELETE FROM $table");
            }
        });
    }

    /**
     * @internal リポジトリ用
     */
    public function query(string $sql, array $params = []): PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        $statement->execute($params);

        return $statement;
    }

    /**
     * @internal リポジトリ用
     */
    public function exec(string $sql): void
    {
        $this->pdo->exec($sql);
    }

    /**
     * 大文字と小文字を区別し、バイト順で並べる照合順序（ORDER BY に付ける）。
     *
     * @internal リポジトリ用
     */
    public function binaryCollation(): string
    {
        return $this->driver === 'pgsql' ? ' COLLATE "C"' : '';
    }

    /**
     * @internal リポジトリ用
     */
    public static function encode(array $value): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION);
    }

    /**
     * @internal リポジトリ用
     */
    public static function decode(string $json): array
    {
        return json_decode($json, true, flags: JSON_THROW_ON_ERROR);
    }
}
