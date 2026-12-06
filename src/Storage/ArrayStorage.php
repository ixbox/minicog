<?php

namespace MiniCog\Storage;

use MiniCog\Storage\ArrayState\ArrayEphemeralRepository;
use MiniCog\Storage\ArrayState\ArrayGroupRepository;
use MiniCog\Storage\ArrayState\ArrayKeyRepository;
use MiniCog\Storage\ArrayState\ArraySessionRepository;
use MiniCog\Storage\ArrayState\ArrayUserRepository;
use MiniCog\Store\StoreInterface;

/**
 * 状態全体を 1 つの配列として StoreInterface（FileStore / MemoryStore）に保存する Storage。
 *
 * 配列のトップレベルキー（データファイルの形式）:
 *   users        小文字のユーザー名 → ユーザー
 *   groups       グループ名 → グループ（members を含む）
 *   sessions     origin_jti → セッション
 *   challenges / authCodes / webSessions  キー → 一時データ（expiresAt を含む）
 *   signingKey   署名鍵
 */
final class ArrayStorage implements Storage
{
    /**
     * トランザクション中の状態。トランザクションの外では null。
     */
    private ?array $state = null;

    private readonly ArrayUserRepository $users;
    private readonly ArrayGroupRepository $groups;
    private readonly ArraySessionRepository $sessions;
    private readonly ArrayEphemeralRepository $challenges;
    private readonly ArrayEphemeralRepository $authCodes;
    private readonly ArrayEphemeralRepository $webSessions;
    private readonly ArrayKeyRepository $keys;

    public function __construct(private readonly StoreInterface $store)
    {
        $this->users = new ArrayUserRepository($this);
        $this->groups = new ArrayGroupRepository($this);
        $this->sessions = new ArraySessionRepository($this);
        $this->challenges = new ArrayEphemeralRepository($this, 'challenges');
        $this->authCodes = new ArrayEphemeralRepository($this, 'authCodes');
        $this->webSessions = new ArrayEphemeralRepository($this, 'webSessions');
        $this->keys = new ArrayKeyRepository($this);
    }

    public function store(): StoreInterface
    {
        return $this->store;
    }

    public function users(): UserRepository
    {
        return $this->users;
    }

    public function groups(): GroupRepository
    {
        return $this->groups;
    }

    public function sessions(): SessionRepository
    {
        return $this->sessions;
    }

    public function challenges(): EphemeralRepository
    {
        return $this->challenges;
    }

    public function authCodes(): EphemeralRepository
    {
        return $this->authCodes;
    }

    public function webSessions(): EphemeralRepository
    {
        return $this->webSessions;
    }

    public function keys(): KeyRepository
    {
        return $this->keys;
    }

    public function transaction(callable $fn): mixed
    {
        if ($this->state !== null) {
            return $fn();
        }

        // ストアの排他ロックの中で $fn を実行し、最後に 1 回だけ書き込む
        return $this->store->update(function (array &$state) use ($fn) {
            $this->state = $state;
            try {
                $result = $fn();
                $state = $this->state;

                return $result;
            } finally {
                $this->state = null;
            }
        });
    }

    public function clear(bool $keys = false): void
    {
        $this->write(function (array &$state) use ($keys) {
            foreach (['users', 'groups', 'sessions', 'challenges', 'authCodes', 'webSessions'] as $key) {
                unset($state[$key]);
            }
            if ($keys) {
                unset($state['signingKey']);
            }
        });
    }

    /**
     * 状態を読む（リポジトリ用）。
     *
     * @internal
     * @template T
     * @param callable(array): T $fn
     * @return T
     */
    public function read(callable $fn): mixed
    {
        return $fn($this->state ?? $this->store->read());
    }

    /**
     * 状態を書き換える（リポジトリ用）。トランザクションの外では、この呼び出しだけで反映する。
     *
     * @internal
     * @template T
     * @param callable(array &$state): T $fn
     * @return T
     */
    public function write(callable $fn): mixed
    {
        if ($this->state !== null) {
            return $fn($this->state);
        }

        return $this->store->update($fn);
    }
}
