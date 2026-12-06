<?php

namespace MiniCog\Storage;

/**
 * MiniCog の永続化。データの種類ごとにリポジトリを持つ。
 *
 * 実装:
 *   - FileStorage: 状態全体を 1 つの配列として JSON ファイルに保存する（ArrayStorage）
 *   - MemoryStorage: 同じくプロセス内メモリに置く（ArrayStorage）
 *   - PdoStorage: SQLite / PostgreSQL に保存する
 *
 * 各リポジトリのメソッドは、それぞれ単独で反映される。
 * 複数の操作をまとめて反映したい（途中で例外が起きたら何も反映しない）場合は transaction() で囲む。
 */
interface Storage
{
    public function users(): UserRepository;

    public function groups(): GroupRepository;

    public function sessions(): SessionRepository;

    /**
     * 認証チャレンジ（NEW_PASSWORD_REQUIRED、PASSWORD_VERIFIER）。
     */
    public function challenges(): EphemeralRepository;

    /**
     * OAuth の認可コード。
     */
    public function authCodes(): EphemeralRepository;

    /**
     * ログイン画面（マネージドログイン）のセッション。
     */
    public function webSessions(): EphemeralRepository;

    /**
     * サインインの失敗回数（総当たり対策）。キーは user:<ユーザー名> または ip:<IP アドレス>。
     */
    public function throttles(): EphemeralRepository;

    public function keys(): KeyRepository;

    /**
     * $fn の中の操作をまとめて反映する。$fn が例外を投げたら何も反映しない。
     * 入れ子にした場合は、いちばん外側のトランザクションにまとまる。
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    public function transaction(callable $fn): mixed;

    /**
     * すべてのデータを消す。
     *
     * @param bool $keys 署名鍵も消すか
     */
    public function clear(bool $keys = false): void;
}
