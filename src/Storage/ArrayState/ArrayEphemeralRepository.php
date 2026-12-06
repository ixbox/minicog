<?php

namespace MiniCog\Storage\ArrayState;

use MiniCog\Storage\ArrayStorage;
use MiniCog\Storage\EphemeralRepository;

/**
 * @internal ArrayStorage の一時データ（state[$kind][キー]）。書き込むたびに期限切れのものを消す。
 */
final class ArrayEphemeralRepository implements EphemeralRepository
{
    public function __construct(
        private readonly ArrayStorage $storage,
        private readonly string $kind,
    ) {
    }

    public function put(string $key, array $value, int $ttl): void
    {
        $now = time();
        $this->storage->write(function (array &$state) use ($key, $value, $ttl, $now) {
            foreach ($state[$this->kind] ?? [] as $id => $entry) {
                if ($entry['expiresAt'] < $now) {
                    unset($state[$this->kind][$id]);
                }
            }
            $state[$this->kind][$key] = ['expiresAt' => $now + $ttl] + $value;
        });
    }

    public function get(string $key): ?array
    {
        return self::valid($this->storage->read(fn (array $state) => $state[$this->kind][$key] ?? null));
    }

    public function take(string $key): ?array
    {
        return self::valid($this->storage->write(function (array &$state) use ($key) {
            $entry = $state[$this->kind][$key] ?? null;
            unset($state[$this->kind][$key]);

            return $entry;
        }));
    }

    public function delete(string $key): void
    {
        $this->storage->write(function (array &$state) use ($key) {
            unset($state[$this->kind][$key]);
        });
    }

    private static function valid(?array $entry): ?array
    {
        return $entry !== null && $entry['expiresAt'] >= time() ? $entry : null;
    }
}
