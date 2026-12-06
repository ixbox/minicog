<?php

namespace MiniCog\Storage;

/**
 * Storage の中身を別の Storage に写す（JSON ファイルから SQLite / PostgreSQL へ移すときなど）。
 *
 * 写すのはユーザー、グループと所属、署名鍵。署名鍵を写すので、発行済みのトークンは移行後も検証できる。
 * セッション（リフレッシュトークン）と一時データは写さないので、移行後はサインインし直しになる。
 */
final class StorageCopier
{
    /**
     * @return array{users: int, groups: int, key: bool} 写した件数
     * @throws \RuntimeException 写し先にユーザーかグループがすでにある場合
     */
    public static function copy(Storage $from, Storage $to): array
    {
        $users = $from->users()->all();
        $groups = $from->groups()->all();
        $key = $from->keys()->get();

        return $to->transaction(function () use ($to, $users, $groups, $key) {
            if ($to->users()->count() > 0 || $to->groups()->count() > 0) {
                throw new \RuntimeException('The destination storage is not empty (users or groups already exist).');
            }

            foreach ($users as $user) {
                $to->users()->save($user);
            }
            foreach ($groups as $group) {
                $to->groups()->save($group);
                foreach ($group['members'] as $username) {
                    $to->groups()->addMember($group['name'], $username);
                }
            }
            if ($key !== null) {
                $to->keys()->save($key);
            }

            return ['users' => count($users), 'groups' => count($groups), 'key' => $key !== null];
        });
    }
}
