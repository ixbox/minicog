<?php

namespace MiniCog\Tests;

use Aws\CognitoIdentityProvider\CognitoIdentityProviderClient;
use MiniCog\Config;
use MiniCog\MiniCog;
use MiniCog\SigningKeys;
use MiniCog\Storage\MemoryStorage;
use MiniCog\TokenService;

final class SigningKeysTest extends TestCase
{
    /** @var list<string> */
    private array $files = [];

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            @unlink($file);
        }
    }

    public function testThumbprintMatchesRfc7638(): void
    {
        $decode = fn (string $value) => base64_decode(strtr($value, '-_', '+/'));
        $details = ['rsa' => [
            'n' => $decode('0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'),
            'e' => $decode('AQAB'),
        ]];

        $this->assertSame('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', SigningKeys::thumbprint($details));
    }

    public function testConfiguredKeySignsTokens(): void
    {
        [$private, $public] = self::rsaKey();
        $this->boot(['signingKeys' => [['file' => $this->write($private)]]]);
        $this->minicog->createConfirmedUser('alice', 'password123');

        $jwks = $this->minicog->jwks()['keys'];
        $this->assertCount(1, $jwks);
        $kid = SigningKeys::thumbprint(openssl_pkey_get_details(openssl_pkey_get_public($public)));
        $this->assertSame($kid, $jwks[0]['kid']);

        $token = $this->login('alice', 'password123')['AccessToken'];
        $this->assertSame($kid, self::header($token)['kid']);
        $this->assertSame(1, openssl_verify(...self::signedParts($token), ...[$public, OPENSSL_ALGO_SHA256]));
        // 保存先には鍵を置かない
        $this->assertNull($this->minicog->storage->keys()->get());
    }

    public function testRotation(): void
    {
        [$oldPrivate, $oldPublic] = self::rsaKey();
        [$newPrivate] = self::rsaKey();
        $storage = new MemoryStorage();

        $before = $this->start($storage, [['pem' => $oldPrivate]]);
        $this->minicog->createConfirmedUser('alice', 'password123');
        $oldToken = $this->login('alice', 'password123')['AccessToken'];

        // 新しい鍵で署名し、前の鍵は公開鍵だけを検証用に残す
        $this->start($storage, [['pem' => $newPrivate], ['pem' => $oldPublic]]);
        $kids = array_column($this->minicog->jwks()['keys'], 'kid');
        $this->assertCount(2, $kids);
        $this->assertSame($before, $kids[1]);
        $this->assertSame('alice', $this->client->getUser(['AccessToken' => $oldToken])['Username']);
        $newToken = $this->login('alice', 'password123')['AccessToken'];
        $this->assertSame($kids[0], self::header($newToken)['kid']);

        // 前の鍵を外すと、前の鍵で署名したトークンは使えなくなる
        $this->start($storage, [['pem' => $newPrivate]]);
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->client->getUser(['AccessToken' => $oldToken]));
        $this->assertSame('alice', $this->client->getUser(['AccessToken' => $newToken])['Username']);
    }

    public function testInvalidKeysFailToBoot(): void
    {
        [, $public] = self::rsaKey();
        $small = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($small, $smallPem);
        $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($ec, $ecPem);

        foreach ([
            [['pem' => $smallPem]],
            [['pem' => $ecPem]],
            [['pem' => $public]],
            [['pem' => 'not a key']],
            [['file' => '/nonexistent/minicog.pem']],
        ] as $keys) {
            try {
                MiniCog::create(['signingKeys' => $keys]);
                $this->fail('expected failure: ' . json_encode($keys));
            } catch (\RuntimeException $e) {
                $this->assertStringContainsString('ign', $e->getMessage());
            }
        }
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_SIGNING_KEY_FILE=/run/secrets/key.pem');
        putenv('MINICOG_PREVIOUS_SIGNING_KEY_FILE=/run/secrets/old.pem');
        try {
            $this->assertSame([['file' => '/run/secrets/key.pem'], ['file' => '/run/secrets/old.pem']], Config::fromEnv()->signingKeys);
        } finally {
            putenv('MINICOG_SIGNING_KEY_FILE');
            putenv('MINICOG_PREVIOUS_SIGNING_KEY_FILE');
        }
        $this->assertSame([], Config::fromEnv()->signingKeys);
    }

    // ------------------------------------------------------------------

    /**
     * @return string 署名に使う鍵の kid
     */
    private function start(MemoryStorage $storage, array $keys): string
    {
        $this->minicog = new MiniCog(Config::fromArray(['userPoolId' => self::POOL_ID, 'signingKeys' => $keys]), $storage);
        $this->client = new CognitoIdentityProviderClient([
            'region' => 'ap-northeast-1',
            'version' => 'latest',
            'credentials' => false,
            'http_handler' => $this->minicog->httpHandler(),
        ]);

        return $this->minicog->jwks()['keys'][0]['kid'];
    }

    /**
     * @return array{0: string, 1: string} 秘密鍵と公開鍵の PEM
     */
    private static function rsaKey(): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $private);

        return [$private, openssl_pkey_get_details($key)['key']];
    }

    private function write(string $pem): string
    {
        $file = tempnam(sys_get_temp_dir(), 'minicog-key-');
        file_put_contents($file, $pem);
        $this->files[] = $file;

        return $file;
    }

    private static function header(string $jwt): array
    {
        return json_decode(base64_decode(strtr(explode('.', $jwt)[0], '-_', '+/')), true);
    }

    /**
     * @return array{0: string, 1: string} 署名対象と署名
     */
    private static function signedParts(string $jwt): array
    {
        [$header, $payload, $signature] = explode('.', $jwt);

        return ["$header.$payload", base64_decode(strtr($signature, '-_', '+/'))];
    }
}
