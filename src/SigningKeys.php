<?php

namespace MiniCog;

/**
 * 設定で渡す署名鍵（signingKeys）。
 *
 * 先頭の鍵でトークンに署名し、2 つめ以降は検証用として JWKS にだけ載せる（ローテーション中の前の鍵）。
 * 先頭の鍵は秘密鍵、2 つめ以降は公開鍵でもよい。kid を省略すると、公開鍵の JWK thumbprint（RFC 7638）にする。
 *
 *   "signingKeys": [
 *     { "file": "/run/secrets/minicog-key.pem" },          // 今の鍵（秘密鍵）
 *     { "file": "/run/secrets/minicog-key-previous.pem" }  // 前の鍵（公開鍵でもよい）
 *   ]
 *
 * 環境変数: MINICOG_SIGNING_KEY_FILE（今の鍵）、MINICOG_SIGNING_KEY（今の鍵の PEM）、
 * MINICOG_PREVIOUS_SIGNING_KEY_FILE（前の鍵）。
 */
final class SigningKeys
{
    /**
     * @param list<array{file?: string, pem?: string, kid?: string}> $entries
     * @return list<array{kid: string, privateKey: string|null, publicKey: string}> 先頭が署名に使う鍵。設定がなければ空
     * @throws \RuntimeException 読めない、RSA でない、2048 bit 未満、先頭が秘密鍵でない場合
     */
    public static function load(array $entries): array
    {
        $keys = [];
        foreach (array_values($entries) as $i => $entry) {
            $pem = $entry['pem'] ?? null;
            if ($pem === null && isset($entry['file'])) {
                $pem = is_file($entry['file']) && is_readable($entry['file']) ? file_get_contents($entry['file']) : false;
                if ($pem === false) {
                    throw new \RuntimeException("Cannot read signing key file: {$entry['file']}");
                }
            }
            if (!is_string($pem) || trim($pem) === '') {
                throw new \RuntimeException("signingKeys[$i] needs file or pem");
            }

            $private = @openssl_pkey_get_private($pem);
            $key = $private ?: @openssl_pkey_get_public($pem);
            if ($key === false) {
                throw new \RuntimeException("signingKeys[$i] is not a valid PEM key");
            }
            $details = openssl_pkey_get_details($key);
            if (($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048) {
                throw new \RuntimeException("signingKeys[$i] must be an RSA key of at least 2048 bits");
            }
            if ($i === 0 && $private === false) {
                throw new \RuntimeException('signingKeys[0] must be a private key (it signs tokens)');
            }

            $privateKey = null;
            if ($private !== false) {
                openssl_pkey_export($private, $privateKey);
            }
            $keys[] = [
                'kid' => $entry['kid'] ?? self::thumbprint($details),
                'privateKey' => $privateKey,
                'publicKey' => $details['key'],
            ];
        }

        return $keys;
    }

    /**
     * RFC 7638 の JWK thumbprint（SHA-256、base64url）。
     */
    public static function thumbprint(array $details): string
    {
        $json = sprintf(
            '{"e":"%s","kty":"RSA","n":"%s"}',
            TokenService::base64url($details['rsa']['e']),
            TokenService::base64url($details['rsa']['n']),
        );

        return TokenService::base64url(hash('sha256', $json, true));
    }
}
