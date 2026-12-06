<?php

namespace MiniCog\Storage\ArrayState;

use MiniCog\Storage\ArrayStorage;
use MiniCog\Storage\GroupRepository;

/**
 * @internal ArrayStorage のグループ（state['groups'][グループ名]、所属は members に持つ）
 */
final class ArrayGroupRepository implements GroupRepository
{
    public function __construct(private readonly ArrayStorage $storage)
    {
    }

    public function find(string $name): ?array
    {
        return $this->storage->read(fn (array $state) => $state['groups'][$name] ?? null);
    }

    public function all(): array
    {
        $groups = $this->storage->read(fn (array $state) => array_values($state['groups'] ?? []));
        usort($groups, fn (array $a, array $b) => strcmp($a['name'], $b['name']));

        return $groups;
    }

    public function count(): int
    {
        return $this->storage->read(fn (array $state) => count($state['groups'] ?? []));
    }

    public function save(array $group): void
    {
        $this->storage->write(function (array &$state) use ($group) {
            $group['members'] = $state['groups'][$group['name']]['members'] ?? [];
            $state['groups'][$group['name']] = $group;
        });
    }

    public function delete(string $name): void
    {
        $this->storage->write(function (array &$state) use ($name) {
            unset($state['groups'][$name]);
        });
    }

    public function groupsOf(string $username): array
    {
        return $this->storage->read(fn (array $state) => array_values(array_filter(
            $state['groups'] ?? [],
            fn (array $group) => in_array($username, $group['members'], true),
        )));
    }

    public function addMember(string $group, string $username): void
    {
        $this->storage->write(function (array &$state) use ($group, $username) {
            if (isset($state['groups'][$group]) && !in_array($username, $state['groups'][$group]['members'], true)) {
                $state['groups'][$group]['members'][] = $username;
            }
        });
    }

    public function removeMember(string $group, string $username): void
    {
        $this->storage->write(function (array &$state) use ($group, $username) {
            if (isset($state['groups'][$group])) {
                $state['groups'][$group]['members'] = array_values(array_diff($state['groups'][$group]['members'], [$username]));
            }
        });
    }

    public function removeUser(string $username): void
    {
        $this->storage->write(function (array &$state) use ($username) {
            foreach ($state['groups'] ?? [] as $name => $group) {
                $state['groups'][$name]['members'] = array_values(array_diff($group['members'], [$username]));
            }
        });
    }
}
