<?php

namespace MiniCog\Storage;

/**
 * グループと所属。
 *
 * グループは name, description, precedence, roleArn, createdAt, updatedAt と、
 * 所属するユーザー名の一覧 members を持つ連想配列。members は addMember / removeMember で変える。
 */
interface GroupRepository
{
    public function find(string $name): ?array;

    /**
     * @return list<array> 名前順
     */
    public function all(): array;

    public function count(): int;

    /**
     * 作成または上書きする。members は無視し、既存の所属を保つ。
     */
    public function save(array $group): void;

    public function delete(string $name): void;

    /**
     * @return list<array> ユーザーが所属するグループ（順序は不定）
     */
    public function groupsOf(string $username): array;

    public function addMember(string $group, string $username): void;

    public function removeMember(string $group, string $username): void;

    /**
     * すべてのグループからユーザーを外す（ユーザーの削除時）。
     */
    public function removeUser(string $username): void;
}
