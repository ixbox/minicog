<?php

namespace MiniCog\Tests;

use Aws\CognitoIdentityProvider\CognitoIdentityProviderClient;
use GuzzleHttp\Psr7\ServerRequest;
use MiniCog\Config;
use MiniCog\MiniCog;
use MiniCog\Srp\SrpServer;
use MiniCog\Srp\SrpStatus;
use MiniCog\Storage\MemoryStorage;
use MiniCog\Storage\Storage;
use MiniCog\Tests\Support\SrpClient;
use Psr\Log\NullLogger;

/**
 * SRP 認証（USER_SRP_AUTH）。
 *
 * GMP 拡張が必要なテストは、GMP がない環境ではスキップする。
 * GMP がない場合の挙動のテストは、SrpStatus で GMP の有無を固定するので、どちらの環境でも動く。
 */
final class SrpTest extends TestCase
{
    // ------------------------------------------------------------------
    // 計算（amazon-cognito-identity-js で作ったテストベクタとの突き合わせ）
    // ------------------------------------------------------------------

    public function testMatchesAmazonCognitoIdentityJsVectors(): void
    {
        $this->requireGmp();
        $vectors = json_decode(file_get_contents(__DIR__ . '/fixtures/srp.json'), true, flags: JSON_THROW_ON_ERROR);
        $this->assertNotEmpty($vectors);

        foreach ($vectors as $v) {
            $server = new SrpServer($v['userPoolId']);

            $verifier = $server->createVerifier($v['username'], $v['password'], $v['salt']);
            $this->assertSame($v['verifier'], $verifier['verifier']);
            $this->assertSame($v['B'], $server->startChallenge($v['verifier'], $v['b'])['B']);

            $args = [$v['username'], $v['verifier'], $v['A'], $v['b'], $v['B'], $v['secretBlock'], $v['timestamp']];
            $this->assertTrue($server->verifySignature(...$args, signature: $v['signature']));
            $this->assertFalse($server->verifySignature(...$args, signature: base64_encode(str_repeat("\0", 32))));

            $wrong = $server->createVerifier($v['username'], $v['password'] . 'x', $v['salt'])['verifier'];
            $this->assertFalse($server->verifySignature($v['username'], $wrong, ...array_slice($args, 2), signature: $v['signature']));

            // テスト用クライアントも SDK と同じ値を出すこと
            $client = new SrpClient($v['userPoolId'], $v['a']);
            $this->assertSame($v['A'], $client->srpA());
            $claim = $client->respond([
                'SALT' => $v['salt'], 'SRP_B' => $v['B'], 'SECRET_BLOCK' => $v['secretBlock'], 'USER_ID_FOR_SRP' => $v['username'],
            ], $v['password'], $v['timestamp']);
            $this->assertSame($v['signature'], $claim['PASSWORD_CLAIM_SIGNATURE']);
        }
    }

    public function testRejectsInvalidA(): void
    {
        $this->requireGmp();
        $server = new SrpServer(self::POOL_ID);

        $this->assertFalse($server->isValidA(''));
        $this->assertFalse($server->isValidA('xyz'));
        $this->assertFalse($server->isValidA('0'));
        $this->assertFalse($server->isValidA(SrpServer::N_HEX));
        $this->assertTrue($server->isValidA('2'));
    }

    // ------------------------------------------------------------------
    // USER_SRP_AUTH
    // ------------------------------------------------------------------

    public function testSignInWithSrp(): void
    {
        $this->bootSrp();
        $this->minicog->createConfirmedUser('alice', 'password123', ['email' => 'alice@example.com']);

        $start = $this->initiateSrp('alice');
        $this->assertSame('PASSWORD_VERIFIER', $start['ChallengeName']);
        $this->assertSame('alice', $start['ChallengeParameters']['USER_ID_FOR_SRP']);
        $this->assertSame('alice', $start['ChallengeParameters']['USERNAME']);
        foreach (['SALT', 'SRP_B', 'SECRET_BLOCK'] as $name) {
            $this->assertNotEmpty($start['ChallengeParameters'][$name]);
        }

        $tokens = $this->srpLogin('alice', 'password123');
        $access = $this->decode($tokens['AccessToken']);
        $this->assertSame('alice', $access['username']);
        $this->assertSame('access', $access['token_use']);
        $this->assertSame('alice', $this->decode($tokens['IdToken'])['cognito:username']);
        $this->assertNotEmpty($tokens['RefreshToken']);

        // エイリアスがなくてもユーザー名の大文字小文字は区別しない
        $this->assertSame('alice', $this->decode($this->srpLogin('ALICE', 'password123')['AccessToken'])['username']);
    }

    public function testSrpErrors(): void
    {
        $this->bootSrp();
        $this->minicog->createConfirmedUser('bob', 'password123');

        $this->expectCognitoError('NotAuthorizedException', fn () => $this->srpLogin('bob', 'wrong-password'));
        $this->expectCognitoError('UserNotFoundException', fn () => $this->initiateSrp('nobody'));
        $this->expectCognitoError('InvalidParameterException', fn () => $this->client->initiateAuth([
            'AuthFlow' => 'USER_SRP_AUTH', 'ClientId' => self::CLIENT_ID, 'AuthParameters' => ['USERNAME' => 'bob', 'SRP_A' => '0'],
        ]));
        $this->expectCognitoError('InvalidParameterException', fn () => $this->client->initiateAuth([
            'AuthFlow' => 'USER_SRP_AUTH', 'ClientId' => self::CLIENT_ID, 'AuthParameters' => ['USERNAME' => 'bob'],
        ]));

        // 書式の違う TIMESTAMP
        $srp = new SrpClient(self::POOL_ID);
        $start = $this->initiateSrp('bob', $srp);
        $this->expectCognitoError('InvalidParameterException', fn () => $this->respondSrp(
            $start,
            $srp->respond($start['ChallengeParameters'], 'password123', '2021-01-05T08:03:09Z'),
        ));

        // 無効化されたユーザー
        $this->client->adminDisableUser(['UserPoolId' => self::POOL_ID, 'Username' => 'bob']);
        $e = $this->expectCognitoError('NotAuthorizedException', fn () => $this->initiateSrp('bob'));
        $this->assertSame('User is disabled.', $e->getAwsErrorMessage());
    }

    public function testChallengeCanBeUsedOnlyOnce(): void
    {
        $this->bootSrp();
        $this->minicog->createConfirmedUser('carol', 'password123');

        $srp = new SrpClient(self::POOL_ID);
        $start = $this->initiateSrp('carol', $srp);
        $claim = $srp->respond($start['ChallengeParameters'], 'password123');

        $this->assertArrayHasKey('AccessToken', $this->respondSrp($start, $claim)['AuthenticationResult']);
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->respondSrp($start, $claim));

        // 間違ったパスワードで失敗したチャレンジも再利用できない
        $start = $this->initiateSrp('carol', $srp);
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->respondSrp($start, $srp->respond($start['ChallengeParameters'], 'wrong')));
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->respondSrp($start, $srp->respond($start['ChallengeParameters'], 'password123')));
    }

    public function testRespondWithoutSession(): void
    {
        $this->bootSrp();
        $this->minicog->createConfirmedUser('dave', 'password123');

        $srp = new SrpClient(self::POOL_ID);
        $start = $this->initiateSrp('dave', $srp);
        unset($start['Session']);

        $result = $this->respondSrp($start, $srp->respond($start['ChallengeParameters'], 'password123'));
        $this->assertArrayHasKey('AccessToken', $result['AuthenticationResult']);
    }

    public function testEmailAsUsername(): void
    {
        $this->bootSrp(['usernameAttributes' => ['email']]);
        $user = $this->minicog->createConfirmedUser('erin@example.com', 'password123');
        $sub = $user['attributes']['sub'];

        $start = $this->initiateSrp('erin@example.com');
        $this->assertSame($sub, $start['ChallengeParameters']['USER_ID_FOR_SRP']);

        $tokens = $this->srpLogin('erin@example.com', 'password123');
        $this->assertSame($sub, $this->decode($tokens['IdToken'])['cognito:username']);
    }

    public function testSecretHash(): void
    {
        $this->bootSrp(['clients' => [['clientId' => 'confidential', 'clientSecret' => 's3cret']]]);
        $this->minicog->createConfirmedUser('frank', 'password123');
        $secretHash = base64_encode(hash_hmac('sha256', 'frankconfidential', 's3cret', true));

        $this->expectCognitoError('NotAuthorizedException', fn () => $this->initiateSrp('frank', clientId: 'confidential'));

        $srp = new SrpClient(self::POOL_ID);
        $start = $this->initiateSrp('frank', $srp, 'confidential', ['SECRET_HASH' => $secretHash]);
        $claim = $srp->respond($start['ChallengeParameters'], 'password123');

        $this->expectCognitoError('NotAuthorizedException', fn () => $this->respondSrp($start, $claim, 'confidential'));
        $start = $this->initiateSrp('frank', $srp, 'confidential', ['SECRET_HASH' => $secretHash]);
        $claim = $srp->respond($start['ChallengeParameters'], 'password123') + ['SECRET_HASH' => $secretHash];
        $this->assertArrayHasKey('AccessToken', $this->respondSrp($start, $claim, 'confidential')['AuthenticationResult']);
    }

    public function testForceChangePasswordAfterSrp(): void
    {
        $this->bootSrp();
        $this->client->adminCreateUser([
            'UserPoolId' => self::POOL_ID, 'Username' => 'grace', 'TemporaryPassword' => 'Temp1234!', 'MessageAction' => 'SUPPRESS',
        ]);

        $srp = new SrpClient(self::POOL_ID);
        $start = $this->initiateSrp('grace', $srp);
        $challenge = $this->respondSrp($start, $srp->respond($start['ChallengeParameters'], 'Temp1234!'));
        $this->assertSame('NEW_PASSWORD_REQUIRED', $challenge['ChallengeName']);

        $this->client->respondToAuthChallenge([
            'ClientId' => self::CLIENT_ID,
            'ChallengeName' => 'NEW_PASSWORD_REQUIRED',
            'Session' => $challenge['Session'],
            'ChallengeResponses' => ['USERNAME' => 'grace', 'NEW_PASSWORD' => 'newpassword1'],
        ]);

        // 新しいパスワードの verifier が作られている
        $this->assertArrayHasKey('AccessToken', $this->srpLogin('grace', 'newpassword1'));
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->srpLogin('grace', 'Temp1234!'));
    }

    public function testPasswordChangesUpdateVerifier(): void
    {
        $this->bootSrp();
        $this->minicog->createConfirmedUser('heidi', 'password123');
        $access = $this->srpLogin('heidi', 'password123')['AccessToken'];

        $this->client->changePassword(['AccessToken' => $access, 'PreviousPassword' => 'password123', 'ProposedPassword' => 'password456']);
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->srpLogin('heidi', 'password123'));
        $this->assertArrayHasKey('AccessToken', $this->srpLogin('heidi', 'password456'));

        $this->client->adminSetUserPassword(['UserPoolId' => self::POOL_ID, 'Username' => 'heidi', 'Password' => 'password789', 'Permanent' => true]);
        $this->assertArrayHasKey('AccessToken', $this->srpLogin('heidi', 'password789'));
    }

    // ------------------------------------------------------------------
    // verifier の保存と移行
    // ------------------------------------------------------------------

    public function testVerifierIsCreatedOnlyWhenSrpIsAvailable(): void
    {
        $this->boot(['srp' => ['enabled' => false]]);
        $this->minicog->createConfirmedUser('ivan', 'password123');
        $this->assertArrayNotHasKey('srp', $this->storedUser('ivan'));

        $this->login('ivan', 'password123');
        $this->assertArrayNotHasKey('srp', $this->storedUser('ivan'));
    }

    public function testExistingUsersGetVerifierOnPasswordSignIn(): void
    {
        $this->requireGmp();
        $store = new MemoryStorage();
        $this->bootWith($store, srp: false);
        $this->minicog->createConfirmedUser('judy', 'password123');

        $this->bootWith($store, srp: true);
        $e = $this->expectCognitoError('NotAuthorizedException', fn () => $this->initiateSrp('judy'));
        $this->assertStringContainsString('Password verifier is not available', $e->getAwsErrorMessage());

        $this->login('judy', 'password123');
        $this->assertArrayHasKey('srp', $this->storedUser('judy'));
        $this->assertArrayHasKey('AccessToken', $this->srpLogin('judy', 'password123'));
    }

    public function testPasswordChangeWhileSrpIsDisabledDropsVerifier(): void
    {
        $this->requireGmp();
        $store = new MemoryStorage();
        $this->bootWith($store, srp: true);
        $this->minicog->createConfirmedUser('ken', 'password123');
        $this->assertArrayHasKey('srp', $this->storedUser('ken'));

        $this->bootWith($store, srp: false);
        $this->client->adminSetUserPassword(['UserPoolId' => self::POOL_ID, 'Username' => 'ken', 'Password' => 'password456', 'Permanent' => true]);
        $this->assertArrayNotHasKey('srp', $this->storedUser('ken'));

        // SRP を有効に戻しても、古いパスワードの verifier は残っていない
        $this->bootWith($store, srp: true);
        $this->expectCognitoError('NotAuthorizedException', fn () => $this->srpLogin('ken', 'password123'));
    }

    // ------------------------------------------------------------------
    // ExplicitAuthFlows
    // ------------------------------------------------------------------

    public function testExplicitAuthFlows(): void
    {
        $this->bootSrp(['clients' => [
            ['clientId' => 'srp-only', 'explicitAuthFlows' => ['ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH']],
            ['clientId' => 'default'],
        ]]);
        $this->minicog->createConfirmedUser('leo', 'password123');

        $e = $this->expectCognitoError('InvalidParameterException', fn () => $this->login('leo', 'password123', 'srp-only'));
        $this->assertSame('USER_PASSWORD_AUTH flow not enabled for this client', $e->getAwsErrorMessage());
        $tokens = $this->srpLogin('leo', 'password123', 'srp-only');
        $this->client->initiateAuth([
            'AuthFlow' => 'REFRESH_TOKEN_AUTH', 'ClientId' => 'srp-only', 'AuthParameters' => ['REFRESH_TOKEN' => $tokens['RefreshToken']],
        ]);

        $this->assertSame(['ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'], $this->explicitAuthFlows('srp-only'));
        $this->assertContains('ALLOW_USER_SRP_AUTH', $this->explicitAuthFlows('default'));
        $this->assertContains('ALLOW_USER_PASSWORD_AUTH', $this->explicitAuthFlows('default'));
    }

    // ------------------------------------------------------------------
    // SRP が使えない場合（GMP の有無にかかわらず動く）
    // ------------------------------------------------------------------

    public function testEnabledByDefaultWhenGmpIsLoaded(): void
    {
        $this->requireGmp();
        $this->boot();
        $this->minicog->createConfirmedUser('mallory', 'password123');

        $this->assertSame('enabled', $this->minicog->srp->describe());
        $this->assertArrayHasKey('srp', $this->storedUser('mallory'));
        $this->assertContains('ALLOW_USER_SRP_AUTH', $this->explicitAuthFlows(self::CLIENT_ID));
        $this->assertArrayHasKey('AccessToken', $this->srpLogin('mallory', 'password123'));
    }

    public function testDisabledByConfig(): void
    {
        $this->boot(['srp' => ['enabled' => false]]);
        $this->minicog->createConfirmedUser('mallory', 'password123');

        $e = $this->expectCognitoError('InvalidParameterException', fn () => $this->initiateSrp('mallory', new FakeSrpA()));
        $this->assertStringContainsString('disabled in MiniCog config', $e->getAwsErrorMessage());
        $this->assertNotContains('ALLOW_USER_SRP_AUTH', $this->explicitAuthFlows(self::CLIENT_ID));
        $this->assertSame('disabled', $this->minicog->srp->describe());
    }

    public function testEnabledWithoutGmpFallsBackToDisabled(): void
    {
        $this->bootWith(new MemoryStorage(), srp: true, gmpLoaded: false);
        $this->minicog->createConfirmedUser('niaj', 'password123');
        $this->assertArrayNotHasKey('srp', $this->storedUser('niaj'));

        $e = $this->expectCognitoError('InvalidParameterException', fn () => $this->initiateSrp('niaj', new FakeSrpA()));
        $this->assertStringContainsString('ext-gmp is not loaded', $e->getAwsErrorMessage());
        $this->assertNotContains('ALLOW_USER_SRP_AUTH', $this->explicitAuthFlows(self::CLIENT_ID));

        // USER_PASSWORD_AUTH は使える
        $this->assertArrayHasKey('AccessToken', $this->login('niaj', 'password123'));

        $settings = (string) $this->minicog->handle(new ServerRequest('GET', '/admin/settings'))->getBody();
        $this->assertStringContainsString('ext-gmp が読み込まれていません', $settings);
    }

    public function testRequiredWithoutGmpFailsToBoot(): void
    {
        $config = Config::fromArray(['userPoolId' => self::POOL_ID, 'srp' => ['required' => true]]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('ext-gmp is not loaded');
        new MiniCog($config, new MemoryStorage(), new NullLogger(), SrpStatus::fromConfig($config, gmpLoaded: false));
    }

    public function testStatus(): void
    {
        $status = static fn (array $srp, bool $gmp) => SrpStatus::fromConfig(Config::fromArray(['srp' => $srp]), gmpLoaded: $gmp);

        // 既定は GMP があれば有効。GMP がなくても警告はしない
        $this->assertSame('enabled', $status([], true)->describe());
        $this->assertSame('disabled (ext-gmp is not loaded)', $status([], false)->describe());
        $this->assertFalse($status([], false)->misconfigured());

        $this->assertSame('disabled', $status(['enabled' => false], true)->describe());
        $this->assertSame('enabled', $status(['enabled' => true], true)->describe());
        // 明示的に有効にしたのに GMP がなければ警告する
        $this->assertSame('disabled (ext-gmp is not loaded)', $status(['enabled' => true], false)->describe());
        $this->assertTrue($status(['enabled' => true], false)->misconfigured());
        // required は enabled を含む
        $this->assertTrue($status(['required' => true], true)->available());
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_SRP=1');
        putenv('MINICOG_SRP_REQUIRED=false');
        try {
            $this->assertSame(['enabled' => true, 'required' => false], Config::fromEnv()->srp);
            putenv('MINICOG_SRP=0');
            $this->assertSame(['enabled' => false, 'required' => false], Config::fromEnv()->srp);
        } finally {
            putenv('MINICOG_SRP');
            putenv('MINICOG_SRP_REQUIRED');
        }
        $this->assertSame([], Config::fromEnv()->srp);
    }

    // ------------------------------------------------------------------
    // 補助
    // ------------------------------------------------------------------

    private function requireGmp(): void
    {
        if (!extension_loaded('gmp')) {
            $this->markTestSkipped('ext-gmp is not loaded');
        }
    }

    private function bootSrp(array $config = []): void
    {
        $this->requireGmp();
        $this->boot($config + ['srp' => ['enabled' => true]]);
    }

    /**
     * ストアを共有して起動し直す（SRP の有効・無効を切り替えたときの挙動を見る）。
     */
    private function bootWith(Storage $store, bool $srp, ?bool $gmpLoaded = null): void
    {
        $config = Config::fromArray(['userPoolId' => self::POOL_ID, 'fixedCode' => '123456', 'srp' => ['enabled' => $srp]]);
        $this->minicog = new MiniCog($config, $store, new NullLogger(), SrpStatus::fromConfig($config, $gmpLoaded));
        $this->client = new CognitoIdentityProviderClient([
            'region' => 'ap-northeast-1',
            'version' => 'latest',
            'credentials' => false,
            'http_handler' => $this->minicog->httpHandler(),
        ]);
    }

    private function storedUser(string $username): array
    {
        return $this->minicog->storage->users()->findByUsername($username);
    }

    private function initiateSrp(string $username, SrpClient|FakeSrpA|null $srp = null, string $clientId = self::CLIENT_ID, array $extra = []): array
    {
        $srp ??= new SrpClient(self::POOL_ID);

        return $this->client->initiateAuth([
            'AuthFlow' => 'USER_SRP_AUTH',
            'ClientId' => $clientId,
            'AuthParameters' => ['USERNAME' => $username, 'SRP_A' => $srp->srpA()] + $extra,
        ])->toArray();
    }

    private function respondSrp(array $start, array $claim, string $clientId = self::CLIENT_ID): array
    {
        return $this->client->respondToAuthChallenge(array_filter([
            'ClientId' => $clientId,
            'ChallengeName' => 'PASSWORD_VERIFIER',
            'Session' => $start['Session'] ?? null,
            'ChallengeResponses' => ['USERNAME' => $start['ChallengeParameters']['USER_ID_FOR_SRP']] + $claim,
        ], fn ($value) => $value !== null))->toArray();
    }

    private function srpLogin(string $username, string $password, string $clientId = self::CLIENT_ID): array
    {
        $srp = new SrpClient(self::POOL_ID);
        $start = $this->initiateSrp($username, $srp, $clientId);

        return $this->respondSrp($start, $srp->respond($start['ChallengeParameters'], $password), $clientId)['AuthenticationResult'];
    }

    /**
     * @return list<string>
     */
    private function explicitAuthFlows(string $clientId): array
    {
        return $this->client->describeUserPoolClient(['UserPoolId' => self::POOL_ID, 'ClientId' => $clientId])['UserPoolClient']['ExplicitAuthFlows'];
    }
}

/**
 * GMP がない環境で USER_SRP_AUTH を送るための、計算をしない SRP_A。
 */
final class FakeSrpA
{
    public function srpA(): string
    {
        return 'abcdef';
    }
}
