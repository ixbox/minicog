<?php

namespace MiniCog\Tests;

use GuzzleHttp\Psr7\ServerRequest;
use MiniCog\Config;
use MiniCog\Http\ClientIp;
use MiniCog\Tests\Support\SrpClient;

/**
 * サインインの総当たり対策（ユーザー単位のロックアウトと、IP 単位の制限）。
 */
final class ThrottleTest extends TestCase
{
    public function testLockoutAfterFiveFailures(): void
    {
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');

        for ($i = 0; $i < 5; $i++) {
            $e = $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'wrong'));
            $this->assertSame('Incorrect username or password.', $e->getAwsErrorMessage());
        }

        // ロック中は正しいパスワードでも弾く
        $e = $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'password123'));
        $this->assertSame('Password attempts exceeded', $e->getAwsErrorMessage());

        // ロックが切れたら入れて、回数も消える
        $this->expireLock('alice', 5);
        $this->assertArrayHasKey('AccessToken', $this->login('alice', 'password123'));
        $this->assertNull($this->minicog->storage->throttles()->get('user:alice'));
    }

    public function testLockDurationDoubles(): void
    {
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');

        $durations = [];
        for ($i = 1; $i <= 8; $i++) {
            $this->expireLock('alice', $i - 1);
            $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'wrong'));
            $entry = $this->minicog->storage->throttles()->get('user:alice');
            $durations[] = $entry['lockedUntil'] === 0 ? 0 : $entry['lockedUntil'] - time();
        }

        $this->assertSame([0, 0, 0, 0, 1, 2, 4, 8], $durations);
    }

    public function testLockoutIsCaseInsensitiveAndSharedWithSrp(): void
    {
        if (!extension_loaded('gmp')) {
            $this->markTestSkipped('ext-gmp is not loaded');
        }
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');

        for ($i = 0; $i < 5; $i++) {
            $this->expectCognitoError('NotAuthorizedException', fn () => $this->login($i % 2 ? 'ALICE' : 'alice', 'wrong'));
        }

        // パスワードで失敗したユーザーは、SRP でも弾く
        $srp = new SrpClient(self::POOL_ID);
        $e = $this->expectCognitoError('NotAuthorizedException', fn () => $this->client->initiateAuth([
            'AuthFlow' => 'USER_SRP_AUTH', 'ClientId' => self::CLIENT_ID, 'AuthParameters' => ['USERNAME' => 'alice', 'SRP_A' => $srp->srpA()],
        ]));
        $this->assertSame('Password attempts exceeded', $e->getAwsErrorMessage());
    }

    public function testSrpFailuresCountTowardsLockout(): void
    {
        if (!extension_loaded('gmp')) {
            $this->markTestSkipped('ext-gmp is not loaded');
        }
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');

        for ($i = 0; $i < 5; $i++) {
            $srp = new SrpClient(self::POOL_ID);
            $start = $this->client->initiateAuth([
                'AuthFlow' => 'USER_SRP_AUTH', 'ClientId' => self::CLIENT_ID, 'AuthParameters' => ['USERNAME' => 'alice', 'SRP_A' => $srp->srpA()],
            ]);
            $this->expectCognitoError('NotAuthorizedException', fn () => $this->client->respondToAuthChallenge([
                'ClientId' => self::CLIENT_ID,
                'ChallengeName' => 'PASSWORD_VERIFIER',
                'Session' => $start['Session'],
                'ChallengeResponses' => ['USERNAME' => 'alice'] + $srp->respond($start['ChallengeParameters'], 'wrong'),
            ]));
        }

        $e = $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'password123'));
        $this->assertSame('Password attempts exceeded', $e->getAwsErrorMessage());
    }

    public function testLockoutCanBeDisabled(): void
    {
        $this->boot(['signInLockout' => false]);
        $this->minicog->createConfirmedUser('alice', 'password123');

        for ($i = 0; $i < 10; $i++) {
            $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'wrong'));
        }
        $this->assertArrayHasKey('AccessToken', $this->login('alice', 'password123'));
    }

    public function testLoginPageIsLockedToo(): void
    {
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');
        for ($i = 0; $i < 5; $i++) {
            $this->expectCognitoError('NotAuthorizedException', fn () => $this->login('alice', 'wrong'));
        }

        $params = ['response_type' => 'code', 'client_id' => 'web', 'redirect_uri' => 'http://localhost:3000/cb', 'scope' => 'openid'];
        $response = $this->minicog->handle(new ServerRequest('POST', 'http://localhost:9229/login', [
            'Content-Type' => 'application/x-www-form-urlencoded',
        ], http_build_query(['params' => json_encode($params), 'username' => 'alice', 'password' => 'password123'])));

        // ログイン画面は、エラーがあると 400 でフォームを返す
        $this->assertSame(400, $response->getStatusCode());
        $this->assertStringContainsString('Password attempts exceeded', (string) $response->getBody());
    }

    public function testIpLimit(): void
    {
        $this->boot(['ipMaxFailures' => 3, 'trustedProxies' => ['10.0.0.0/8']]);
        $this->minicog->createConfirmedUser('alice', 'password123');

        // 存在しないユーザーでの失敗も数える
        $this->assertSame('UserNotFoundException', $this->apiError('nobody', '203.0.113.5'));
        $this->assertSame('NotAuthorizedException', $this->apiError('alice', '203.0.113.5'));
        $this->assertSame('UserNotFoundException', $this->apiError('nobody2', '203.0.113.5'));
        $this->assertSame('TooManyRequestsException', $this->apiError('alice', '203.0.113.5', 'password123'));

        // ほかの IP は影響を受けない
        $this->assertNull($this->apiError('alice', '203.0.113.6', 'password123'));

        // 信頼するプロキシの後ろでは X-Forwarded-For のアドレスで数える
        $this->assertSame('TooManyRequestsException', $this->apiError('alice', '10.1.2.3', 'password123', '203.0.113.5'));
        $this->assertNull($this->apiError('alice', '10.1.2.3', 'password123', '198.51.100.7'));
    }

    public function testClientIp(): void
    {
        $request = fn (string $remote, string $forwarded = '') => new ServerRequest('GET', '/', $forwarded === '' ? [] : ['X-Forwarded-For' => $forwarded], null, '1.1', ['REMOTE_ADDR' => $remote]);
        $trusted = ['10.0.0.0/8', '192.168.1.1', '2001:db8::/32'];

        $this->assertSame('203.0.113.5', ClientIp::resolve($request('203.0.113.5', '1.2.3.4'), $trusted), '信頼しない接続元のヘッダーは無視する');
        $this->assertSame('1.2.3.4', ClientIp::resolve($request('10.0.0.1', '1.2.3.4'), $trusted));
        $this->assertSame('1.2.3.4', ClientIp::resolve($request('10.0.0.1', '9.9.9.9, 1.2.3.4, 192.168.1.1'), $trusted), '右から見て最初の信頼しないアドレス');
        $this->assertSame('10.0.0.1', ClientIp::resolve($request('10.0.0.1'), $trusted));
        $this->assertSame('2001:db9::1', ClientIp::resolve($request('2001:db8::5', '2001:db9::1'), $trusted));
        $this->assertNull(ClientIp::resolve(new ServerRequest('GET', '/'), $trusted), 'インプロセス利用');

        $this->assertTrue(ClientIp::isTrusted('10.255.0.1', ['10.0.0.0/8']));
        $this->assertFalse(ClientIp::isTrusted('11.0.0.1', ['10.0.0.0/8']));
        $this->assertTrue(ClientIp::isTrusted('192.168.1.130', ['192.168.1.128/25']));
        $this->assertFalse(ClientIp::isTrusted('192.168.1.127', ['192.168.1.128/25']));
        $this->assertFalse(ClientIp::isTrusted('::1', ['127.0.0.1']));
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_TRUSTED_PROXIES=10.0.0.0/8, 127.0.0.1');
        putenv('MINICOG_SIGN_IN_LOCKOUT=0');
        putenv('MINICOG_IP_MAX_FAILURES=100');
        try {
            $config = Config::fromEnv();
            $this->assertSame(['10.0.0.0/8', '127.0.0.1'], $config->trustedProxies);
            $this->assertFalse($config->signInLockout);
            $this->assertSame(100, $config->ipMaxFailures);
        } finally {
            putenv('MINICOG_TRUSTED_PROXIES');
            putenv('MINICOG_SIGN_IN_LOCKOUT');
            putenv('MINICOG_IP_MAX_FAILURES');
        }
    }

    // ------------------------------------------------------------------

    private function expireLock(string $username, int $count): void
    {
        $this->minicog->storage->throttles()->put("user:$username", ['count' => $count, 'lockedUntil' => time() - 1], 900);
    }

    /**
     * @return string|null エラーの __type（成功なら null）
     */
    private function apiError(string $username, string $remote, string $password = 'wrong', ?string $forwarded = null): ?string
    {
        $headers = ['Content-Type' => 'application/x-amz-json-1.1', 'X-Amz-Target' => 'AWSCognitoIdentityProviderService.InitiateAuth'];
        if ($forwarded !== null) {
            $headers['X-Forwarded-For'] = $forwarded;
        }
        $response = $this->minicog->handle(new ServerRequest('POST', 'http://localhost:9229/', $headers, json_encode([
            'AuthFlow' => 'USER_PASSWORD_AUTH',
            'ClientId' => self::CLIENT_ID,
            'AuthParameters' => ['USERNAME' => $username, 'PASSWORD' => $password],
        ]), '1.1', ['REMOTE_ADDR' => $remote]));

        return $response->getStatusCode() === 200 ? null : json_decode((string) $response->getBody(), true)['__type'];
    }
}
