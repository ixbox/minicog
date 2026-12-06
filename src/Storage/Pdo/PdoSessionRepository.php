<?php

namespace MiniCog\Storage\Pdo;

use MiniCog\Storage\PdoStorage;
use MiniCog\Storage\SessionRepository;

/**
 * @internal PdoStorage のセッション（minicog_sessions）
 */
final class PdoSessionRepository implements SessionRepository
{
    public function __construct(private readonly PdoStorage $storage)
    {
    }

    public function create(string $originJti, array $session): void
    {
        $this->storage->query(
            'INSERT INTO minicog_sessions (origin_jti, refresh_token_hash, username, expires_at, data) VALUES (?, ?, ?, ?, ?)',
            [$originJti, $session['refreshTokenHash'], $session['username'], $session['expiresAt'], PdoStorage::encode($session)],
        );
    }

    public function find(string $originJti): ?array
    {
        $data = $this->storage->query('SELECT data FROM minicog_sessions WHERE origin_jti = ?', [$originJti])->fetchColumn();

        return $data === false ? null : PdoStorage::decode($data);
    }

    public function findByRefreshTokenHash(string $hash): ?array
    {
        $row = $this->storage->query('SELECT origin_jti, data FROM minicog_sessions WHERE refresh_token_hash = ?', [$hash])->fetch();

        return $row === false ? null : [(string) $row['origin_jti'], PdoStorage::decode($row['data'])];
    }

    public function delete(string $originJti): void
    {
        $this->storage->query('DELETE FROM minicog_sessions WHERE origin_jti = ?', [$originJti]);
    }

    public function deleteForUser(string $username): void
    {
        $this->storage->query('DELETE FROM minicog_sessions WHERE username = ?', [$username]);
    }

    public function countActive(?string $username = null): int
    {
        $sql = 'SELECT COUNT(*) FROM minicog_sessions WHERE expires_at >= ?';
        $params = [time()];
        if ($username !== null) {
            $sql .= ' AND username = ?';
            $params[] = $username;
        }

        return (int) $this->storage->query($sql, $params)->fetchColumn();
    }
}
