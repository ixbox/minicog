<?php

namespace MiniCog\Storage;

/**
 * 有効期限のある一時データ（認証チャレンジ、認可コード、ログイン画面のセッション）。
 *
 * 値には expiresAt（UNIX 時刻）を加えて保存する。期限切れのものは返さない。
 */
interface EphemeralRepository
{
    /**
     * @param int $ttl 有効期間（秒）
     */
    public function put(string $key, array $value, int $ttl): void;

    public function get(string $key): ?array;

    /**
     * 取り出すと同時に消す。同じキーを同時に取り出しても、値を受け取れるのは 1 つだけ。
     */
    public function take(string $key): ?array;

    public function delete(string $key): void;
}
