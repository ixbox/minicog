<?php

namespace MiniCog\Storage\Pdo;

use MiniCog\Storage\KeyRepository;
use MiniCog\Storage\PdoStorage;

/**
 * @internal PdoStorage の署名鍵（minicog_keys の name = 'signing' の行）
 */
final class PdoKeyRepository implements KeyRepository
{
    private const NAME = 'signing';

    public function __construct(private readonly PdoStorage $storage)
    {
    }

    public function get(): ?array
    {
        $data = $this->storage->query('SELECT data FROM minicog_keys WHERE name = ?', [self::NAME])->fetchColumn();

        return $data === false ? null : PdoStorage::decode($data);
    }

    public function save(array $key): void
    {
        $this->storage->query(
            'INSERT INTO minicog_keys (name, data) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET data = excluded.data',
            [self::NAME, PdoStorage::encode($key)],
        );
    }

    public function delete(): void
    {
        $this->storage->query('DELETE FROM minicog_keys WHERE name = ?', [self::NAME]);
    }
}
