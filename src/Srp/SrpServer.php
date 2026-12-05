<?php

namespace MiniCog\Srp;

use GMP;

/**
 * Cognito の SRP 認証（USER_SRP_AUTH）のサーバー側の計算。
 *
 * amazon-cognito-identity-js の AuthenticationHelper と同じ式で計算する。
 * GMP 拡張に依存するのはこのクラスだけ。SrpStatus::available() が true のときだけ生成する。
 *
 *   N, g  RFC 5054 の 3072-bit グループ（g = 2）
 *   k     H(padHex(N) || padHex(g))
 *   x     H(padHex(salt) || H(poolName || username || ":" || password))
 *   v     g^x mod N（サーバーに保存する verifier）
 *   B     (k·v + g^b) mod N
 *   u     H(padHex(A) || padHex(B))
 *   S     (A · v^u)^b mod N
 *   key   HKDF-SHA256(ikm = padHex(S), salt = padHex(u), info = "Caldera Derived Key") の先頭 16 バイト
 *   署名  HMAC-SHA256(key, poolName || username || SECRET_BLOCK（base64 デコード後）|| TIMESTAMP)
 *
 * H は SHA-256。padHex は hex 文字列を偶数桁に揃え、最上位ビットが立っていれば 00 を前置する。
 * poolName はユーザープール ID の "_" より後ろの部分。
 */
final class SrpServer
{
    public const N_HEX = 'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1'
        . '29024E088A67CC74020BBEA63B139B22514A08798E3404DD'
        . 'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245'
        . 'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
        . 'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D'
        . 'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F'
        . '83655D23DCA3AD961C62F356208552BB9ED529077096966D'
        . '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B'
        . 'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9'
        . 'DE2BCBF6955817183995497CEA956AE515D2261898FA0510'
        . '15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64'
        . 'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7'
        . 'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B'
        . 'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C'
        . 'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31'
        . '43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF';

    private const INFO = 'Caldera Derived Key';

    private readonly GMP $n;
    private readonly GMP $g;
    private readonly GMP $k;
    private readonly string $poolName;

    public function __construct(string $userPoolId)
    {
        $this->n = gmp_init(self::N_HEX, 16);
        $this->g = gmp_init(2);
        $this->k = gmp_init(self::hexHash(self::padHex($this->n) . self::padHex($this->g)), 16);
        $this->poolName = explode('_', $userPoolId, 2)[1] ?? $userPoolId;
    }

    /**
     * パスワードから verifier を作る。
     *
     * @param string|null $saltHex 省略するとランダムな 16 バイト（テストで固定するときだけ指定する）
     * @return array{salt: string, verifier: string} どちらも hex
     */
    public function createVerifier(string $username, string $password, ?string $saltHex = null): array
    {
        $saltHex ??= bin2hex(random_bytes(16));
        $x = $this->x(gmp_init($saltHex, 16), $username, $password);

        return [
            'salt' => $saltHex,
            'verifier' => gmp_strval(gmp_powm($this->g, $x, $this->n), 16),
        ];
    }

    /**
     * チャレンジ用のサーバー側の値 b と B を作る。
     *
     * @param string|null $bHex 省略するとランダムな 256 bit（テストで固定するときだけ指定する）
     * @return array{b: string, B: string} どちらも hex
     */
    public function startChallenge(string $verifierHex, ?string $bHex = null): array
    {
        $v = gmp_init($verifierHex, 16);
        do {
            $b = $bHex !== null ? gmp_init($bHex, 16) : gmp_import(random_bytes(32));
            $B = gmp_mod(gmp_add(gmp_mul($this->k, $v), gmp_powm($this->g, $b, $this->n)), $this->n);
        } while ($bHex === null && gmp_cmp($B, 0) === 0);

        return ['b' => gmp_strval($b, 16), 'B' => gmp_strval($B, 16)];
    }

    /**
     * SRP_A が有効な値か（hex で、A mod N ≠ 0）。
     */
    public function isValidA(string $aHex): bool
    {
        if ($aHex === '' || !ctype_xdigit($aHex)) {
            return false;
        }

        return gmp_cmp(gmp_mod(gmp_init($aHex, 16), $this->n), 0) !== 0;
    }

    /**
     * クライアントの PASSWORD_CLAIM_SIGNATURE を検証する。
     *
     * @param string $secretBlock ChallengeParameters で返した SECRET_BLOCK（base64）
     * @param string $signature   クライアントが送った PASSWORD_CLAIM_SIGNATURE（base64）
     */
    public function verifySignature(
        string $username,
        string $verifierHex,
        string $aHex,
        string $bHex,
        string $bigBHex,
        string $secretBlock,
        string $timestamp,
        string $signature,
    ): bool {
        if (!$this->isValidA($aHex)) {
            return false;
        }

        $expected = $this->signature($username, $verifierHex, $aHex, $bHex, $bigBHex, $secretBlock, $timestamp);

        return $expected !== null && hash_equals($expected, $signature);
    }

    /**
     * 期待される署名（base64）。u = 0 のときは null。
     */
    public function signature(
        string $username,
        string $verifierHex,
        string $aHex,
        string $bHex,
        string $bigBHex,
        string $secretBlock,
        string $timestamp,
    ): ?string {
        $A = gmp_init($aHex, 16);
        $u = gmp_init(self::hexHash(self::padHex($A) . self::padHex(gmp_init($bigBHex, 16))), 16);
        if (gmp_cmp($u, 0) === 0) {
            return null;
        }

        $v = gmp_init($verifierHex, 16);
        $base = gmp_mod(gmp_mul($A, gmp_powm($v, $u, $this->n)), $this->n);
        $S = gmp_powm($base, gmp_init($bHex, 16), $this->n);

        $key = hash_hkdf('sha256', hex2bin(self::padHex($S)), 16, self::INFO, hex2bin(self::padHex($u)));
        $message = $this->poolName . $username . base64_decode($secretBlock) . $timestamp;

        return base64_encode(hash_hmac('sha256', $message, $key, true));
    }

    private function x(GMP $salt, string $username, string $password): GMP
    {
        $inner = hash('sha256', $this->poolName . $username . ':' . $password);

        return gmp_init(self::hexHash(self::padHex($salt) . $inner), 16);
    }

    /**
     * amazon-cognito-identity-js の padHex と同じ（非負の値のみ扱う）。
     */
    public static function padHex(GMP $value): string
    {
        $hex = gmp_strval($value, 16);
        if (strlen($hex) % 2 !== 0) {
            $hex = '0' . $hex;
        }
        if (strpbrk($hex[0], '89abcdef') !== false) {
            $hex = '00' . $hex;
        }

        return $hex;
    }

    private static function hexHash(string $hex): string
    {
        return hash('sha256', hex2bin($hex));
    }
}
