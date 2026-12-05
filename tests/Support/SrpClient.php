<?php

namespace MiniCog\Tests\Support;

use GMP;
use MiniCog\Srp\SrpServer;

/**
 * テスト用の SRP クライアント。amazon-cognito-identity-js の AuthenticationHelper と CognitoUser のクライアント側の計算を移植したもの。
 *
 * AWS SDK for PHP は SRP のクライアントを持たないので、USER_SRP_AUTH の E2E テストに使う。
 */
final class SrpClient
{
    private readonly GMP $n;
    private readonly GMP $g;
    private readonly GMP $k;
    private readonly GMP $a;
    private readonly GMP $bigA;
    private readonly string $poolName;

    /**
     * @param string|null $aHex 省略するとランダム（テストベクタと突き合わせるときだけ指定する）
     */
    public function __construct(string $userPoolId, ?string $aHex = null)
    {
        $this->n = gmp_init(SrpServer::N_HEX, 16);
        $this->g = gmp_init(2);
        $this->k = gmp_init(self::hexHash(SrpServer::padHex($this->n) . SrpServer::padHex($this->g)), 16);
        $this->poolName = explode('_', $userPoolId, 2)[1];
        $this->a = $aHex !== null ? gmp_init($aHex, 16) : gmp_import(random_bytes(128));
        $this->bigA = gmp_powm($this->g, $this->a, $this->n);
    }

    public function srpA(): string
    {
        return gmp_strval($this->bigA, 16);
    }

    /**
     * PASSWORD_VERIFIER チャレンジへの応答（USERNAME 以外）を作る。
     *
     * @param array{SALT: string, SRP_B: string, SECRET_BLOCK: string, USER_ID_FOR_SRP: string} $parameters
     * @return array{PASSWORD_CLAIM_SECRET_BLOCK: string, PASSWORD_CLAIM_SIGNATURE: string, TIMESTAMP: string}
     */
    public function respond(array $parameters, string $password, ?string $timestamp = null): array
    {
        $username = $parameters['USER_ID_FOR_SRP'];
        $timestamp ??= gmdate('D M j H:i:s \U\T\C Y');

        $bigB = gmp_init($parameters['SRP_B'], 16);
        $salt = gmp_init($parameters['SALT'], 16);
        $u = gmp_init(self::hexHash(SrpServer::padHex($this->bigA) . SrpServer::padHex($bigB)), 16);
        $x = gmp_init(self::hexHash(SrpServer::padHex($salt) . hash('sha256', "{$this->poolName}$username:$password")), 16);

        // S = (B - k * g^x) ^ (a + u * x) mod N
        $base = gmp_mod(gmp_sub($bigB, gmp_mul($this->k, gmp_powm($this->g, $x, $this->n))), $this->n);
        $S = gmp_powm($base, gmp_add($this->a, gmp_mul($u, $x)), $this->n);

        $key = hash_hkdf('sha256', hex2bin(SrpServer::padHex($S)), 16, 'Caldera Derived Key', hex2bin(SrpServer::padHex($u)));
        $message = $this->poolName . $username . base64_decode($parameters['SECRET_BLOCK']) . $timestamp;

        return [
            'PASSWORD_CLAIM_SECRET_BLOCK' => $parameters['SECRET_BLOCK'],
            'PASSWORD_CLAIM_SIGNATURE' => base64_encode(hash_hmac('sha256', $message, $key, true)),
            'TIMESTAMP' => $timestamp,
        ];
    }

    private static function hexHash(string $hex): string
    {
        return hash('sha256', hex2bin($hex));
    }
}
