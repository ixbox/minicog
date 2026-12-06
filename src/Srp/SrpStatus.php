<?php

namespace MiniCog\Srp;

use MiniCog\Config;

/**
 * SRP 認証（USER_SRP_AUTH）を使えるかどうか。
 *
 * 既定（srp.enabled を指定しない）では、GMP 拡張が読み込まれていれば使える。
 *   - srp.enabled = false（MINICOG_SRP=0）: 使わない
 *   - srp.enabled = true（MINICOG_SRP=1）: 使う。GMP がなければ警告して無効にする
 *   - srp.required = true（MINICOG_SRP_REQUIRED=1）: 使う。GMP がなければ起動を失敗させる
 *     （MiniCog のコンストラクタが例外を投げる）
 *
 * クライアント単位の許可は explicitAuthFlows で別に判定する。
 */
final class SrpStatus
{
    /**
     * @param bool|null $enabled null なら自動（GMP があれば使う）
     */
    public function __construct(
        public readonly ?bool $enabled,
        public readonly bool $required,
        public readonly bool $gmpLoaded,
    ) {
    }

    /**
     * @param bool|null $gmpLoaded テストで GMP の有無を固定するときだけ指定する
     */
    public static function fromConfig(Config $config, ?bool $gmpLoaded = null): self
    {
        $required = (bool) ($config->srp['required'] ?? false);
        $enabled = $config->srp['enabled'] ?? null;

        return new self(
            enabled: $required ? true : ($enabled === null ? null : (bool) $enabled),
            required: $required,
            gmpLoaded: $gmpLoaded ?? extension_loaded('gmp'),
        );
    }

    public function available(): bool
    {
        return $this->enabled !== false && $this->gmpLoaded;
    }

    /**
     * 設定で明示的に有効にしたのに使えない（GMP がない）。警告の対象。
     */
    public function misconfigured(): bool
    {
        return $this->enabled === true && !$this->gmpLoaded;
    }

    /**
     * 管理画面や起動時の表示用。
     */
    public function describe(): string
    {
        return match (true) {
            $this->available() => 'enabled',
            $this->enabled === false => 'disabled',
            default => 'disabled (ext-gmp is not loaded)',
        };
    }

    /**
     * USER_SRP_AUTH を拒否するときのメッセージ。
     */
    public function unavailableMessage(): string
    {
        return $this->enabled === false
            ? 'USER_SRP_AUTH is disabled in MiniCog config (srp.enabled=false / MINICOG_SRP=0). Enable it, or use USER_PASSWORD_AUTH (Amplify: authFlowType "USER_PASSWORD_AUTH").'
            : 'USER_SRP_AUTH is unavailable because ext-gmp is not loaded. Install ext-gmp, or use USER_PASSWORD_AUTH (Amplify: authFlowType "USER_PASSWORD_AUTH").';
    }

    /**
     * srp.required なのに使えない場合に、起動を止める。
     */
    public function assertBootable(): void
    {
        if ($this->required && !$this->available()) {
            throw new \RuntimeException('srp.required is set but ext-gmp is not loaded. Install ext-gmp or unset srp.required.');
        }
    }
}
