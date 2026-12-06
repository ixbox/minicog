<?php

namespace MiniCog\Storage\ArrayState;

use MiniCog\Storage\ArrayStorage;
use MiniCog\Storage\UserRepository;

/**
 * @internal ArrayStorage のユーザー（state['users'][小文字のユーザー名]）
 */
final class ArrayUserRepository implements UserRepository
{
    public function __construct(private readonly ArrayStorage $storage)
    {
    }

    public function findByUsername(string $username): ?array
    {
        return $this->storage->read(fn (array $state) => $state['users'][self::key($username)] ?? null);
    }

    public function findByAttribute(string $name, string $value): ?array
    {
        return $this->storage->read(function (array $state) use ($name, $value) {
            foreach ($state['users'] ?? [] as $user) {
                $actual = $user['attributes'][$name] ?? null;
                if ($actual !== null && strcasecmp($actual, $value) === 0) {
                    return $user;
                }
            }

            return null;
        });
    }

    public function findBySub(string $sub): ?array
    {
        return $this->storage->read(function (array $state) use ($sub) {
            foreach ($state['users'] ?? [] as $user) {
                if (($user['attributes']['sub'] ?? null) === $sub) {
                    return $user;
                }
            }

            return null;
        });
    }

    public function all(): array
    {
        $users = $this->storage->read(fn (array $state) => array_values($state['users'] ?? []));
        usort($users, fn (array $a, array $b) => [$a['createdAt'], $a['username']] <=> [$b['createdAt'], $b['username']]);

        return $users;
    }

    public function count(): int
    {
        return $this->storage->read(fn (array $state) => count($state['users'] ?? []));
    }

    public function save(array $user): void
    {
        $this->storage->write(function (array &$state) use ($user) {
            $state['users'][self::key($user['username'])] = $user;
        });
    }

    public function delete(string $username): void
    {
        $this->storage->write(function (array &$state) use ($username) {
            unset($state['users'][self::key($username)]);
        });
    }

    private static function key(string $username): string
    {
        return mb_strtolower($username);
    }
}
