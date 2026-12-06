<?php

namespace MiniCog\Storage;

/**
 * サインインのセッション（リフレッシュトークン 1 つに対応する）。キーは origin_jti。
 *
 * セッションは refreshTokenHash, username, clientId, scopes, authTime, expiresAt を持つ連想配列。
 */
interface SessionRepository
{
    public function create(string $originJti, array $session): void;

    /**
     * 期限切れでも返す（アクセストークンの失効判定は呼び出し側で行う）。
     */
    public function find(string $originJti): ?array;

    /**
     * @return array{0: string, 1: array}|null origin_jti とセッション（期限切れでも返す）
     */
    public function findByRefreshTokenHash(string $hash): ?array;

    public function delete(string $originJti): void;

    /**
     * ユーザーのセッションをすべて消す（GlobalSignOut、ユーザーの削除時）。
     */
    public function deleteForUser(string $username): void;

    /**
     * 期限内のセッション数。
     */
    public function countActive(?string $username = null): int;
}
