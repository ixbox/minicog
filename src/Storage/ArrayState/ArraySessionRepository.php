<?php

namespace MiniCog\Storage\ArrayState;

use MiniCog\Storage\ArrayStorage;
use MiniCog\Storage\SessionRepository;

/**
 * @internal ArrayStorage のセッション（state['sessions'][origin_jti]）
 */
final class ArraySessionRepository implements SessionRepository
{
    public function __construct(private readonly ArrayStorage $storage)
    {
    }

    public function create(string $originJti, array $session): void
    {
        $this->storage->write(function (array &$state) use ($originJti, $session) {
            $state['sessions'][$originJti] = $session;
        });
    }

    public function find(string $originJti): ?array
    {
        return $this->storage->read(fn (array $state) => $state['sessions'][$originJti] ?? null);
    }

    public function findByRefreshTokenHash(string $hash): ?array
    {
        return $this->storage->read(function (array $state) use ($hash) {
            foreach ($state['sessions'] ?? [] as $id => $session) {
                if (hash_equals($session['refreshTokenHash'], $hash)) {
                    return [(string) $id, $session];
                }
            }

            return null;
        });
    }

    public function delete(string $originJti): void
    {
        $this->storage->write(function (array &$state) use ($originJti) {
            unset($state['sessions'][$originJti]);
        });
    }

    public function deleteForUser(string $username): void
    {
        $this->storage->write(function (array &$state) use ($username) {
            foreach ($state['sessions'] ?? [] as $id => $session) {
                if (($session['username'] ?? null) === $username) {
                    unset($state['sessions'][$id]);
                }
            }
        });
    }

    public function countActive(?string $username = null): int
    {
        $now = time();

        return $this->storage->read(fn (array $state) => count(array_filter(
            $state['sessions'] ?? [],
            fn (array $session) => $session['expiresAt'] >= $now && ($username === null || $session['username'] === $username),
        )));
    }
}
