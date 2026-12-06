<?php

namespace MiniCog\Cognito;

use MiniCog\Config;
use MiniCog\Storage\Storage;

/**
 * サインインの総当たり対策。
 *
 * ユーザー単位（signInLockout、既定で有効）: Cognito と同じく、5 回続けて失敗するとロックする。
 * ロック時間は 1 秒から失敗のたびに倍になり、最大 15 分。ロック中は NotAuthorizedException（Password attempts exceeded）。
 * 成功すると回数を消す。最後の失敗から 15 分たっても消える。
 *
 * IP 単位（ipMaxFailures、既定は無効）: 15 分間に指定回数より多く失敗した IP アドレスは、
 * TooManyRequestsException で弾く。クライアントの IP は ClientIp で求める。
 */
final class SignInThrottle
{
    private const THRESHOLD = 5;
    private const MAX_LOCK_SECONDS = 900;
    private const WINDOW_SECONDS = 900;

    public function __construct(
        private readonly Storage $storage,
        private readonly Config $config,
    ) {
    }

    /**
     * IP アドレスが弾かれていないか（ユーザーを探す前に呼ぶ）。
     */
    public function assertIpAllowed(?string $ip): void
    {
        if ($ip === null || $this->config->ipMaxFailures === null) {
            return;
        }
        $entry = $this->storage->throttles()->get(self::ipKey($ip));
        if ($entry !== null && $entry['count'] >= $this->config->ipMaxFailures) {
            throw new CognitoException('TooManyRequestsException', 'Too many requests');
        }
    }

    /**
     * ユーザーがロックされていないか（パスワードを検証する前に呼ぶ）。
     */
    public function assertUserAllowed(string $username): void
    {
        if (!$this->config->signInLockout) {
            return;
        }
        $entry = $this->storage->throttles()->get(self::userKey($username));
        if ($entry !== null && ($entry['lockedUntil'] ?? 0) > time()) {
            throw CognitoException::notAuthorized('Password attempts exceeded');
        }
    }

    /**
     * 失敗を記録する。ユーザーが存在しない場合は $username に null を渡す（IP 単位だけ数える）。
     */
    public function recordFailure(?string $username, ?string $ip): void
    {
        $now = time();
        $this->storage->transaction(function () use ($username, $ip, $now) {
            $throttles = $this->storage->throttles();

            if ($username !== null && $this->config->signInLockout) {
                $key = self::userKey($username);
                $count = ($throttles->get($key)['count'] ?? 0) + 1;
                $lockedUntil = $count >= self::THRESHOLD
                    ? $now + min(2 ** ($count - self::THRESHOLD), self::MAX_LOCK_SECONDS)
                    : 0;
                $throttles->put($key, ['count' => $count, 'lockedUntil' => $lockedUntil], max(self::WINDOW_SECONDS, $lockedUntil - $now));
            }

            if ($ip !== null && $this->config->ipMaxFailures !== null) {
                $key = self::ipKey($ip);
                $count = ($throttles->get($key)['count'] ?? 0) + 1;
                $throttles->put($key, ['count' => $count], self::WINDOW_SECONDS);
            }
        });
    }

    public function recordSuccess(string $username): void
    {
        if ($this->config->signInLockout) {
            $this->storage->throttles()->delete(self::userKey($username));
        }
    }

    private static function userKey(string $username): string
    {
        return 'user:' . mb_strtolower($username);
    }

    private static function ipKey(string $ip): string
    {
        return 'ip:' . $ip;
    }
}
