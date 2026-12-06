<?php

namespace MiniCog\Storage\Pdo;

use MiniCog\Storage\PdoStorage;

/**
 * PdoStorage のテーブル定義とマイグレーション。SQLite と PostgreSQL の両方で通る SQL だけを使う。
 *
 * マイグレーションを足すときは MIGRATIONS の末尾に追加する（適用済みのものは変えない）。
 *
 * @internal
 */
final class PdoSchema
{
    /**
     * @var array<int, list<string>> バージョン → SQL
     */
    private const MIGRATIONS = [
        1 => [
            // ユーザー本体（data に JSON）。検索に使う値だけ列にする
            'CREATE TABLE minicog_users (
                username_lc TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                sub TEXT NOT NULL UNIQUE,
                created_at BIGINT NOT NULL,
                data TEXT NOT NULL
            )',
            'CREATE INDEX minicog_users_created ON minicog_users (created_at, username)',
            // エイリアス（email など）での検索用
            'CREATE TABLE minicog_user_attributes (
                username_lc TEXT NOT NULL,
                name TEXT NOT NULL,
                value_lc TEXT NOT NULL,
                PRIMARY KEY (username_lc, name)
            )',
            'CREATE INDEX minicog_user_attributes_value ON minicog_user_attributes (name, value_lc)',
            'CREATE TABLE minicog_groups (
                name TEXT PRIMARY KEY,
                data TEXT NOT NULL
            )',
            'CREATE TABLE minicog_group_members (
                group_name TEXT NOT NULL,
                username TEXT NOT NULL,
                position BIGINT NOT NULL,
                PRIMARY KEY (group_name, username)
            )',
            'CREATE INDEX minicog_group_members_username ON minicog_group_members (username)',
            'CREATE TABLE minicog_sessions (
                origin_jti TEXT PRIMARY KEY,
                refresh_token_hash TEXT NOT NULL,
                username TEXT NOT NULL,
                expires_at BIGINT NOT NULL,
                data TEXT NOT NULL
            )',
            'CREATE INDEX minicog_sessions_refresh_token ON minicog_sessions (refresh_token_hash)',
            'CREATE INDEX minicog_sessions_username ON minicog_sessions (username)',
            // 認証チャレンジ、認可コード、ログイン画面のセッション
            'CREATE TABLE minicog_ephemeral (
                kind TEXT NOT NULL,
                id TEXT NOT NULL,
                expires_at BIGINT NOT NULL,
                data TEXT NOT NULL,
                PRIMARY KEY (kind, id)
            )',
            'CREATE INDEX minicog_ephemeral_expires ON minicog_ephemeral (kind, expires_at)',
            'CREATE TABLE minicog_keys (
                name TEXT PRIMARY KEY,
                data TEXT NOT NULL
            )',
        ],
    ];

    public static function latestVersion(): int
    {
        return max(array_keys(self::MIGRATIONS));
    }

    /**
     * マイグレーションがすべて適用済みか（テーブルがまだなければ false）。
     */
    public static function isCurrent(PdoStorage $storage): bool
    {
        try {
            return (int) $storage->query('SELECT MAX(version) FROM minicog_schema')->fetchColumn() >= self::latestVersion();
        } catch (\PDOException) {
            return false;
        }
    }

    /**
     * 未適用のマイグレーションを流す。PdoStorage::transaction() の中で呼ぶ。
     */
    public static function migrate(PdoStorage $storage): void
    {
        $storage->exec('CREATE TABLE IF NOT EXISTS minicog_schema (version BIGINT PRIMARY KEY)');
        $current = (int) $storage->query('SELECT COALESCE(MAX(version), 0) FROM minicog_schema')->fetchColumn();

        foreach (self::MIGRATIONS as $version => $statements) {
            if ($version <= $current) {
                continue;
            }
            foreach ($statements as $sql) {
                $storage->exec($sql);
            }
            $storage->query('INSERT INTO minicog_schema (version) VALUES (?)', [$version]);
        }
    }
}
