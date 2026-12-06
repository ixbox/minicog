<?php

namespace MiniCog\Storage\Pdo;

use MiniCog\Storage\GroupRepository;
use MiniCog\Storage\PdoStorage;

/**
 * @internal PdoStorage のグループ（minicog_groups）と所属（minicog_group_members、追加した順）
 */
final class PdoGroupRepository implements GroupRepository
{
    public function __construct(private readonly PdoStorage $storage)
    {
    }

    public function find(string $name): ?array
    {
        return $this->hydrate($this->storage->query('SELECT name, data FROM minicog_groups WHERE name = ?', [$name])->fetchAll())[0] ?? null;
    }

    public function all(): array
    {
        return $this->hydrate($this->storage->query(
            'SELECT name, data FROM minicog_groups ORDER BY name' . $this->storage->binaryCollation(),
        )->fetchAll());
    }

    public function count(): int
    {
        return (int) $this->storage->query('SELECT COUNT(*) FROM minicog_groups')->fetchColumn();
    }

    public function save(array $group): void
    {
        unset($group['members']);
        $this->storage->query(
            'INSERT INTO minicog_groups (name, data) VALUES (?, ?)
             ON CONFLICT (name) DO UPDATE SET data = excluded.data',
            [$group['name'], PdoStorage::encode($group)],
        );
    }

    public function delete(string $name): void
    {
        $this->storage->transaction(function () use ($name) {
            $this->storage->query('DELETE FROM minicog_group_members WHERE group_name = ?', [$name]);
            $this->storage->query('DELETE FROM minicog_groups WHERE name = ?', [$name]);
        });
    }

    public function groupsOf(string $username): array
    {
        return $this->hydrate($this->storage->query(
            'SELECT g.name, g.data FROM minicog_groups g
             JOIN minicog_group_members m ON m.group_name = g.name
             WHERE m.username = ?',
            [$username],
        )->fetchAll());
    }

    public function addMember(string $group, string $username): void
    {
        $this->storage->transaction(function () use ($group, $username) {
            if ($this->storage->query('SELECT 1 FROM minicog_groups WHERE name = ?', [$group])->fetchColumn() === false) {
                return;
            }
            $this->storage->query(
                'INSERT INTO minicog_group_members (group_name, username, position)
                 SELECT ?, ?, COALESCE(MAX(position), 0) + 1 FROM minicog_group_members WHERE group_name = ?
                 ON CONFLICT (group_name, username) DO NOTHING',
                [$group, $username, $group],
            );
        });
    }

    public function removeMember(string $group, string $username): void
    {
        $this->storage->query('DELETE FROM minicog_group_members WHERE group_name = ? AND username = ?', [$group, $username]);
    }

    public function removeUser(string $username): void
    {
        $this->storage->query('DELETE FROM minicog_group_members WHERE username = ?', [$username]);
    }

    /**
     * @param list<array{name: string, data: string}> $rows
     * @return list<array> members を加えたグループ
     */
    private function hydrate(array $rows): array
    {
        if ($rows === []) {
            return [];
        }

        $names = array_column($rows, 'name');
        $placeholders = implode(', ', array_fill(0, count($names), '?'));
        $members = array_fill_keys($names, []);
        $statement = $this->storage->query(
            "SELECT group_name, username FROM minicog_group_members WHERE group_name IN ($placeholders) ORDER BY position",
            $names,
        );
        foreach ($statement->fetchAll() as $row) {
            $members[$row['group_name']][] = $row['username'];
        }

        return array_map(
            fn (array $row) => PdoStorage::decode($row['data']) + ['members' => $members[$row['name']]],
            $rows,
        );
    }
}
