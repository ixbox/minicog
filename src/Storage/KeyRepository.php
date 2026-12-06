<?php

namespace MiniCog\Storage;

/**
 * トークンの署名鍵（kid, privateKey, publicKey）。
 */
interface KeyRepository
{
    public function get(): ?array;

    public function save(array $key): void;

    public function delete(): void;
}
