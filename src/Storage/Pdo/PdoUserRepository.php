<?php

namespace MiniCog\Storage\Pdo;

use MiniCog\Storage\PdoStorage;
use MiniCog\Storage\UserRepository;

/**
 * @internal PdoStorage のユーザー（minicog_users、属性の検索用に minicog_user_attributes）
 */
final class PdoUserRepository implements UserRepository
{
    public function __construct(private readonly PdoStorage $storage)
    {
    }

    public function findByUsername(string $username): ?array
    {
        return $this->one('SELECT data FROM minicog_users WHERE username_lc = ?', [mb_strtolower($username)]);
    }

    public function findByAttribute(string $name, string $value): ?array
    {
        return $this->one(
            'SELECT u.data FROM minicog_users u
             JOIN minicog_user_attributes a ON a.username_lc = u.username_lc
             WHERE a.name = ? AND a.value_lc = ?
             ORDER BY u.created_at, u.username' . $this->storage->binaryCollation() . '
             LIMIT 1',
            [$name, mb_strtolower($value)],
        );
    }

    public function findBySub(string $sub): ?array
    {
        return $this->one('SELECT data FROM minicog_users WHERE sub = ?', [$sub]);
    }

    public function all(): array
    {
        $rows = $this->storage->query(
            'SELECT data FROM minicog_users ORDER BY created_at, username' . $this->storage->binaryCollation(),
        )->fetchAll(\PDO::FETCH_COLUMN);

        return array_map(PdoStorage::decode(...), $rows);
    }

    public function count(): int
    {
        return (int) $this->storage->query('SELECT COUNT(*) FROM minicog_users')->fetchColumn();
    }

    public function save(array $user): void
    {
        $key = mb_strtolower($user['username']);
        $this->storage->transaction(function () use ($user, $key) {
            $this->storage->query(
                'INSERT INTO minicog_users (username_lc, username, sub, created_at, data) VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT (username_lc) DO UPDATE SET
                    username = excluded.username, sub = excluded.sub, created_at = excluded.created_at, data = excluded.data',
                [$key, $user['username'], $user['attributes']['sub'], $user['createdAt'], PdoStorage::encode($user)],
            );

            $this->storage->query('DELETE FROM minicog_user_attributes WHERE username_lc = ?', [$key]);
            foreach ($user['attributes'] as $name => $value) {
                $this->storage->query(
                    'INSERT INTO minicog_user_attributes (username_lc, name, value_lc) VALUES (?, ?, ?)',
                    [$key, (string) $name, mb_strtolower((string) $value)],
                );
            }
        });
    }

    public function delete(string $username): void
    {
        $key = mb_strtolower($username);
        $this->storage->transaction(function () use ($key) {
            $this->storage->query('DELETE FROM minicog_user_attributes WHERE username_lc = ?', [$key]);
            $this->storage->query('DELETE FROM minicog_users WHERE username_lc = ?', [$key]);
        });
    }

    private function one(string $sql, array $params): ?array
    {
        $data = $this->storage->query($sql, $params)->fetchColumn();

        return $data === false ? null : PdoStorage::decode($data);
    }
}
