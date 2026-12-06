<?php

namespace MiniCog\Storage;

/**
 * プロセス内メモリに状態を保持する。テストや SDK のインプロセス利用向け。
 */
final class MemoryStorage extends ArrayStorage
{
    /**
     * @param array $state 初期状態（FileStorage のデータファイルと同じ形式）
     */
    public function __construct(private array $data = [])
    {
        parent::__construct();
    }

    protected function readState(): array
    {
        return $this->data;
    }

    protected function updateState(callable $fn): mixed
    {
        $state = $this->data;
        $result = $fn($state);
        // 例外時は反映しない
        $this->data = $state;

        return $result;
    }
}
