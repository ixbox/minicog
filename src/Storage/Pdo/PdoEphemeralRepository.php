<?php

namespace MiniCog\Storage\Pdo;

use MiniCog\Storage\EphemeralRepository;
use MiniCog\Storage\PdoStorage;

/**
 * @internal PdoStorage の一時データ（minicog_ephemeral、kind で種類を分ける）。書き込むたびに期限切れのものを消す。
 */
final class PdoEphemeralRepository implements EphemeralRepository
{
    public function __construct(
        private readonly PdoStorage $storage,
        private readonly string $kind,
    ) {
    }

    public function put(string $key, array $value, int $ttl): void
    {
        $now = time();
        $entry = ['expiresAt' => $now + $ttl] + $value;
        $this->storage->transaction(function () use ($key, $entry, $now) {
            $this->storage->query('DELETE FROM minicog_ephemeral WHERE kind = ? AND expires_at < ?', [$this->kind, $now]);
            $this->storage->query(
                'INSERT INTO minicog_ephemeral (kind, id, expires_at, data) VALUES (?, ?, ?, ?)
                 ON CONFLICT (kind, id) DO UPDATE SET expires_at = excluded.expires_at, data = excluded.data',
                [$this->kind, $key, $entry['expiresAt'], PdoStorage::encode($entry)],
            );
        });
    }

    public function get(string $key): ?array
    {
        $data = $this->storage->query(
            'SELECT data FROM minicog_ephemeral WHERE kind = ? AND id = ? AND expires_at >= ?',
            [$this->kind, $key, time()],
        )->fetchColumn();

        return $data === false ? null : PdoStorage::decode($data);
    }

    public function take(string $key): ?array
    {
        return $this->storage->transaction(function () use ($key) {
            $row = $this->storage->query(
                'SELECT expires_at, data FROM minicog_ephemeral WHERE kind = ? AND id = ?',
                [$this->kind, $key],
            )->fetch();
            if ($row === false) {
                return null;
            }
            $deleted = $this->storage->query('DELETE FROM minicog_ephemeral WHERE kind = ? AND id = ?', [$this->kind, $key])->rowCount();

            return $deleted === 1 && (int) $row['expires_at'] >= time() ? PdoStorage::decode($row['data']) : null;
        });
    }

    public function delete(string $key): void
    {
        $this->storage->query('DELETE FROM minicog_ephemeral WHERE kind = ? AND id = ?', [$this->kind, $key]);
    }
}
