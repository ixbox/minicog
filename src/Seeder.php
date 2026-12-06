<?php

namespace MiniCog;

use MiniCog\Cognito\UserPool;
use MiniCog\Storage\Storage;

/**
 * 設定ファイルの seed（ユーザーとグループ）を投入する。
 *
 * 保存先が空（ユーザーもグループもない）のときだけ投入する。管理画面でデータを初期化すると、
 * 次に MiniCog を生成したとき（php -S では次のリクエスト）に投入し直される。
 *
 *   "seed": {
 *     "groups": [{ "name": "admins", "description": "...", "precedence": 1, "roleArn": "..." }],
 *     "users": [{
 *       "username": "alice", "password": "password123",
 *       "attributes": { "email": "alice@example.com" },
 *       "groups": ["admins"],
 *       "status": "CONFIRMED"            // 省略時 CONFIRMED。FORCE_CHANGE_PASSWORD なら初回にパスワード変更
 *     }]
 *   }
 *
 * email / phone_number を指定して *_verified を省略した場合は、検証済み（"true"）として作る。
 */
final class Seeder
{
    /**
     * @return bool 投入したか
     */
    public static function apply(array $seed, Storage $storage, UserPool $users): bool
    {
        if (($seed['users'] ?? []) === [] && ($seed['groups'] ?? []) === []) {
            return false;
        }
        if (!self::isEmpty($storage)) {
            return false;
        }

        return $storage->transaction(function () use ($seed, $storage, $users) {
            // 同時に起動したほかのプロセスが先に投入していたら何もしない
            if (!self::isEmpty($storage)) {
                return false;
            }

            foreach ($seed['groups'] ?? [] as $group) {
                $users->createGroup((string) $group['name'], [
                    'Description' => $group['description'] ?? null,
                    'Precedence' => $group['precedence'] ?? null,
                    'RoleArn' => $group['roleArn'] ?? null,
                ]);
            }

            foreach ($seed['users'] ?? [] as $entry) {
                $attributes = $entry['attributes'] ?? [];
                foreach (['email', 'phone_number'] as $name) {
                    if (isset($attributes[$name]) && !isset($attributes["{$name}_verified"])) {
                        $attributes["{$name}_verified"] = 'true';
                    }
                }

                $user = $users->create(
                    (string) $entry['username'],
                    isset($entry['password']) ? (string) $entry['password'] : null,
                    $attributes,
                    $entry['status'] ?? UserPool::STATUS_CONFIRMED,
                );
                foreach ($entry['groups'] ?? [] as $group) {
                    $users->setMembership($user['username'], (string) $group, true);
                }
            }

            return true;
        });
    }

    private static function isEmpty(Storage $storage): bool
    {
        return $storage->users()->count() === 0 && $storage->groups()->count() === 0;
    }
}
