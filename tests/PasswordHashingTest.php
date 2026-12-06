<?php

namespace MiniCog\Tests;

use MiniCog\Config;
use MiniCog\MiniCog;
use MiniCog\Storage\MemoryStorage;

final class PasswordHashingTest extends TestCase
{
    public function testBcryptByDefault(): void
    {
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');

        $this->assertSame('2y', password_get_info($this->hashOf('alice'))['algo']);
        $this->assertSame(4, password_get_info($this->hashOf('alice'))['options']['cost']);
    }

    public function testArgon2id(): void
    {
        $this->requireArgon2id();
        $this->boot(['passwordHashing' => ['algorithm' => 'argon2id', 'memory_cost' => 8192, 'time_cost' => 1]]);
        $this->minicog->createConfirmedUser('alice', 'password123');

        $this->assertSame('argon2id', password_get_info($this->hashOf('alice'))['algo']);
        $this->assertArrayHasKey('AccessToken', $this->login('alice', 'password123'));
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'wrong'));
    }

    public function testRehashOnSignIn(): void
    {
        $this->requireArgon2id();
        $storage = new MemoryStorage();
        (new MiniCog(Config::fromArray(['userPoolId' => self::POOL_ID]), $storage))->createConfirmedUser('alice', 'password123');
        $this->assertStringStartsWith('$2y$04$', $storage->users()->findByUsername('alice')['passwordHash']);

        $this->minicog = new MiniCog(Config::fromArray([
            'userPoolId' => self::POOL_ID,
            'passwordHashing' => ['algorithm' => 'argon2id', 'memory_cost' => 8192, 'time_cost' => 1],
        ]), $storage);
        $this->client = $this->clientFor($this->minicog);

        // 間違ったパスワードでは作り直さない
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'wrong'));
        $this->assertStringStartsWith('$2y$04$', $storage->users()->findByUsername('alice')['passwordHash']);

        $this->login('alice', 'password123');
        $this->assertStringStartsWith('$argon2id$', $storage->users()->findByUsername('alice')['passwordHash']);
        $this->assertArrayHasKey('AccessToken', $this->login('alice', 'password123'));
    }

    public function testBcryptCost(): void
    {
        $this->boot(['passwordHashing' => ['algorithm' => 'bcrypt', 'cost' => 6]]);
        $this->minicog->createConfirmedUser('alice', 'password123');

        $this->assertSame(6, password_get_info($this->hashOf('alice'))['options']['cost']);
    }

    public function testUnknownAlgorithmFailsToBoot(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unknown passwordHashing.algorithm');
        MiniCog::create(['passwordHashing' => ['algorithm' => 'md5']]);
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_PASSWORD_HASH=argon2id');
        try {
            $this->assertSame(['algorithm' => 'argon2id'], Config::fromEnv()->passwordHashing);
        } finally {
            putenv('MINICOG_PASSWORD_HASH');
        }
    }

    private function hashOf(string $username): string
    {
        return $this->minicog->storage->users()->findByUsername($username)['passwordHash'];
    }

    private function requireArgon2id(): void
    {
        if (!defined('PASSWORD_ARGON2ID')) {
            $this->markTestSkipped('argon2id is not supported by this PHP');
        }
    }

    private function clientFor(MiniCog $minicog): \Aws\CognitoIdentityProvider\CognitoIdentityProviderClient
    {
        return new \Aws\CognitoIdentityProvider\CognitoIdentityProviderClient([
            'region' => 'ap-northeast-1',
            'version' => 'latest',
            'credentials' => false,
            'http_handler' => $minicog->httpHandler(),
        ]);
    }
}
