<?php

namespace MiniCog\Tests;

use MiniCog\Config;
use MiniCog\MiniCog;
use MiniCog\Storage\MemoryStorage;

final class SeedTest extends TestCase
{
    private const SEED = [
        'groups' => [
            ['name' => 'admins', 'description' => 'Administrators', 'precedence' => 1],
            ['name' => 'readers'],
        ],
        'users' => [
            [
                'username' => 'alice',
                'password' => 'password123',
                'attributes' => ['email' => 'alice@example.com', 'name' => 'Alice'],
                'groups' => ['admins', 'readers'],
            ],
            [
                'username' => 'bob',
                'password' => 'Temp1234!',
                'status' => 'FORCE_CHANGE_PASSWORD',
            ],
        ],
    ];

    public function testSeedsEmptyStorage(): void
    {
        $this->boot(['seed' => self::SEED]);

        $tokens = $this->login('alice', 'password123');
        $id = $this->decode($tokens['IdToken']);
        $this->assertSame('alice@example.com', $id['email']);
        $this->assertTrue($id['email_verified']);
        $this->assertSame('Alice', $id['name']);
        $this->assertSame(['admins', 'readers'], $id['cognito:groups']);

        $group = $this->client->getGroup(['UserPoolId' => self::POOL_ID, 'GroupName' => 'admins'])['Group'];
        $this->assertSame('Administrators', $group['Description']);
        $this->assertSame(1, $group['Precedence']);

        $challenge = $this->client->initiateAuth([
            'AuthFlow' => 'USER_PASSWORD_AUTH',
            'ClientId' => self::CLIENT_ID,
            'AuthParameters' => ['USERNAME' => 'bob', 'PASSWORD' => 'Temp1234!'],
        ]);
        $this->assertSame('NEW_PASSWORD_REQUIRED', $challenge['ChallengeName']);
    }

    public function testDoesNotSeedNonEmptyStorage(): void
    {
        $storage = new MemoryStorage();
        $config = Config::fromArray(['userPoolId' => self::POOL_ID]);
        (new MiniCog($config, $storage))->createConfirmedUser('carol', 'password123');

        new MiniCog(Config::fromArray(['userPoolId' => self::POOL_ID, 'seed' => self::SEED]), $storage);

        $this->assertSame(['carol'], array_column($storage->users()->all(), 'username'));
        $this->assertSame(0, $storage->groups()->count());
    }

    public function testSeedsOnlyOnceAndAgainAfterReset(): void
    {
        $storage = new MemoryStorage();
        $config = Config::fromArray(['userPoolId' => self::POOL_ID, 'seed' => self::SEED]);

        new MiniCog($config, $storage);
        new MiniCog($config, $storage);
        $this->assertSame(2, $storage->users()->count());

        // 管理画面の「データの初期化」のあと、次の起動で投入し直す
        $storage->clear();
        new MiniCog($config, $storage);
        $this->assertSame(['alice', 'bob'], array_column($storage->users()->all(), 'username'));
    }

    public function testInvalidSeedFailsToBoot(): void
    {
        $this->expectException(\MiniCog\Cognito\CognitoException::class);
        MiniCog::create(['userPoolId' => self::POOL_ID, 'seed' => [
            'users' => [['username' => 'dave', 'password' => 'short']],
        ]]);
    }

    public function testInvalidSeedLeavesStorageEmpty(): void
    {
        $storage = new MemoryStorage();
        try {
            new MiniCog(Config::fromArray(['userPoolId' => self::POOL_ID, 'seed' => [
                'groups' => [['name' => 'admins']],
                'users' => [['username' => 'erin', 'password' => 'password123', 'groups' => ['missing']]],
            ]]), $storage);
            $this->fail('exception expected');
        } catch (\MiniCog\Cognito\CognitoException $e) {
            $this->assertSame('ResourceNotFoundException', $e->type);
        }

        // 途中で失敗したら何も投入しない
        $this->assertSame(0, $storage->users()->count());
        $this->assertSame(0, $storage->groups()->count());
    }
}
