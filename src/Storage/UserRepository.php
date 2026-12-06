<?php

namespace MiniCog\Storage;

/**
 * ユーザー。ユーザーは UserPool が組み立てる連想配列のまま保存する
 * （username, passwordHash, attributes, status, enabled, createdAt, updatedAt, codes, srp?）。
 */
interface UserRepository
{
    /**
     * 大文字と小文字を区別せずに探す。
     */
    public function findByUsername(string $username): ?array;

    /**
     * 属性（email、phone_number など）の値で探す。大文字と小文字は区別しない。
     */
    public function findByAttribute(string $name, string $value): ?array;

    public function findBySub(string $sub): ?array;

    /**
     * @return list<array> 作成日時、ユーザー名の順
     */
    public function all(): array;

    public function count(): int;

    /**
     * ユーザー名（大文字と小文字を区別しない）をキーに、作成または上書きする。
     */
    public function save(array $user): void;

    public function delete(string $username): void;
}
