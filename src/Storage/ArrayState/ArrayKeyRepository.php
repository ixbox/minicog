<?php

namespace MiniCog\Storage\ArrayState;

use MiniCog\Storage\ArrayStorage;
use MiniCog\Storage\KeyRepository;

/**
 * @internal ArrayStorage の署名鍵（state['signingKey']）
 */
final class ArrayKeyRepository implements KeyRepository
{
    public function __construct(private readonly ArrayStorage $storage)
    {
    }

    public function get(): ?array
    {
        return $this->storage->read(fn (array $state) => $state['signingKey'] ?? null);
    }

    public function save(array $key): void
    {
        $this->storage->write(function (array &$state) use ($key) {
            $state['signingKey'] = $key;
        });
    }

    public function delete(): void
    {
        $this->storage->write(function (array &$state) {
            unset($state['signingKey']);
        });
    }
}
