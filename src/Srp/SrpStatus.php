<?php

namespace MiniCog\Srp;

use MiniCog\Config;

/**
 * SRP 認証（USER_SRP_AUTH）を使えるかどうか。
 *
 * 次の両方を満たすときだけ使える（クライアント単位の許可は explicitAuthFlows で別に判定する）。
 *   - 設定で有効になっている（srp.enabled / MINICOG_SRP=1）
 *   - GMP 拡張が読み込まれている
 *
 * 有効にしたのに GMP がない場合は、SRP を無効にして起動を続ける。
 * srp.required（MINICOG_SRP_REQUIRED=1）なら、起動を失敗させる（MiniCog のコンストラクタが例外を投げる）。
 * required は enabled を含む（required だけ指定しても有効になる）。
 */
final class SrpStatus
{
    public function __construct(
        public readonly bool $enabled,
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

        return new self(
            enabled: $required || (bool) ($config->srp['enabled'] ?? false),
            required: $required,
            gmpLoaded: $gmpLoaded ?? extension_loaded('gmp'),
        );
    }

    public function available(): bool
    {
        return $this->enabled && $this->gmpLoaded;
    }

    /**
     * 設定で有効にしたのに使えない（GMP がない）。
     */
    public function misconfigured(): bool
    {
        return $this->enabled && !$this->gmpLoaded;
    }

    /**
     * 管理画面や起動時の表示用。
     */
    public function describe(): string
    {
        return match (true) {
            $this->available() => 'enabled',
            $this->misconfigured() => 'disabled (ext-gmp is not loaded)',
            default => 'disabled',
        };
    }

    /**
     * USER_SRP_AUTH を拒否するときのメッセージ。
     */
    public function unavailableMessage(): string
    {
        return $this->misconfigured()
            ? 'USER_SRP_AUTH is enabled in MiniCog config but ext-gmp is not loaded. Install ext-gmp, or use USER_PASSWORD_AUTH (Amplify: authFlowType "USER_PASSWORD_AUTH").'
            : 'USER_SRP_AUTH is not enabled in MiniCog. Set srp.enabled (MINICOG_SRP=1) with ext-gmp, or use USER_PASSWORD_AUTH (Amplify: authFlowType "USER_PASSWORD_AUTH").';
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
