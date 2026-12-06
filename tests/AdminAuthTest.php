<?php

namespace MiniCog\Tests;

use Aws\CognitoIdentityProvider\CognitoIdentityProviderClient;
use GuzzleHttp\Psr7\ServerRequest;
use MiniCog\Cognito\CognitoException;
use MiniCog\Cognito\SigV4Verifier;
use MiniCog\Config;

/**
 * 管理系の Cognito API の認証（SigV4）。エラーは本物の Cognito と同じ例外名・メッセージにする。
 */
final class AdminAuthTest extends TestCase
{
    private const KEY = ['accessKeyId' => 'AKIAMINICOGTEST', 'secretAccessKey' => 'minicog-secret'];

    public function testAdminOperationsAreOpenWithoutCredentialsConfigured(): void
    {
        $this->boot();
        $this->client->adminCreateUser(['UserPoolId' => self::POOL_ID, 'Username' => 'alice', 'MessageAction' => 'SUPPRESS']);
        $this->assertCount(1, $this->client->listUsers(['UserPoolId' => self::POOL_ID])['Users']);
    }

    public function testSignedRequestsAreAccepted(): void
    {
        $this->boot(['adminCredentials' => [self::KEY]]);
        $admin = $this->signedClient(self::KEY['accessKeyId'], self::KEY['secretAccessKey']);

        $admin->adminCreateUser(['UserPoolId' => self::POOL_ID, 'Username' => 'alice', 'TemporaryPassword' => 'Temp1234!', 'MessageAction' => 'SUPPRESS']);
        $admin->adminSetUserPassword(['UserPoolId' => self::POOL_ID, 'Username' => 'alice', 'Password' => 'password123', 'Permanent' => true]);
        $admin->createGroup(['UserPoolId' => self::POOL_ID, 'GroupName' => 'admins']);
        $this->assertSame('alice', $admin->listUsers(['UserPoolId' => self::POOL_ID])['Users'][0]['Username']);
        $this->assertSame(self::POOL_ID, $admin->describeUserPool(['UserPoolId' => self::POOL_ID])['UserPool']['Id']);

        // 公開系の操作は、署名がなくても、署名付きでも受け付ける
        $this->assertArrayHasKey('AccessToken', $this->login('alice', 'password123'));
        $this->assertArrayHasKey('AuthenticationResult', $admin->initiateAuth([
            'AuthFlow' => 'USER_PASSWORD_AUTH',
            'ClientId' => self::CLIENT_ID,
            'AuthParameters' => ['USERNAME' => 'alice', 'PASSWORD' => 'password123'],
        ])->toArray());
    }

    public function testUnsignedAdminRequestIsRejected(): void
    {
        $this->boot(['adminCredentials' => [self::KEY]]);

        $e = $this->expectCognitoError('MissingAuthenticationTokenException', fn () => $this->client->adminGetUser([
            'UserPoolId' => self::POOL_ID, 'Username' => 'alice',
        ]));
        $this->assertSame('Missing Authentication Token', $e->getAwsErrorMessage());
        $this->expectCognitoError('MissingAuthenticationTokenException', fn () => $this->client->listUsers(['UserPoolId' => self::POOL_ID]));
        $this->expectCognitoError('MissingAuthenticationTokenException', fn () => $this->client->describeUserPoolClient([
            'UserPoolId' => self::POOL_ID, 'ClientId' => self::CLIENT_ID,
        ]));

        // 公開系は今までどおり
        $this->client->signUp(['ClientId' => self::CLIENT_ID, 'Username' => 'bob', 'Password' => 'password123']);
    }

    public function testUnknownAccessKeyIsRejected(): void
    {
        $this->boot(['adminCredentials' => [self::KEY]]);

        $e = $this->expectCognitoError('UnrecognizedClientException', fn () => $this->signedClient('AKIAUNKNOWN', 'x')->listUsers([
            'UserPoolId' => self::POOL_ID,
        ]));
        $this->assertSame('The security token included in the request is invalid.', $e->getAwsErrorMessage());
    }

    public function testWrongSecretIsRejected(): void
    {
        $this->boot(['adminCredentials' => [self::KEY]]);

        $e = $this->expectCognitoError('InvalidSignatureException', fn () => $this->signedClient(self::KEY['accessKeyId'], 'wrong')->listUsers([
            'UserPoolId' => self::POOL_ID,
        ]));
        $this->assertStringStartsWith('The request signature we calculated does not match', $e->getAwsErrorMessage());
    }

    public function testWrongRegionIsRejected(): void
    {
        $this->boot(['adminCredentials' => [self::KEY]]);

        $e = $this->expectCognitoError('InvalidSignatureException', fn () => $this->signedClient(self::KEY['accessKeyId'], self::KEY['secretAccessKey'], 'us-east-1')->listUsers([
            'UserPoolId' => self::POOL_ID,
        ]));
        $this->assertStringContainsString("not 'us-east-1'", $e->getAwsErrorMessage());
    }

    public function testExpiredAndMalformedSignatures(): void
    {
        $verifier = new SigV4Verifier([self::KEY['accessKeyId'] => self::KEY['secretAccessKey']], 'ap-northeast-1');
        $now = gmmktime(6, 31, 20, 12, 6, 2026);
        $body = '{"UserPoolId":"ap-northeast-1_test"}';
        $signed = function (string $amzDate) use ($body) {
            $request = new ServerRequest('POST', 'https://cognito-idp.ap-northeast-1.amazonaws.com/', [
                'Host' => 'cognito-idp.ap-northeast-1.amazonaws.com',
                'Content-Type' => 'application/x-amz-json-1.1',
                'X-Amz-Date' => $amzDate,
                'X-Amz-Target' => 'AWSCognitoIdentityProviderService.ListUsers',
            ], $body);
            $scope = substr($amzDate, 0, 8) . '/ap-northeast-1/cognito-idp/aws4_request';
            $headers = ['content-type', 'host', 'x-amz-date', 'x-amz-target'];
            $signature = SigV4Verifier::signature($request, $body, $headers, $amzDate, $scope, self::KEY['secretAccessKey']);

            return $request->withHeader('Authorization', sprintf(
                'AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s',
                self::KEY['accessKeyId'],
                $scope,
                implode(';', $headers),
                $signature,
            ));
        };

        $verifier->verify($signed('20261206T063000Z'), $body, $now);

        $this->assertCognitoException(
            'InvalidSignatureException',
            'Signature expired: 20261206T060000Z is now earlier than 20261206T062620Z (20261206T063120Z - 5 min.)',
            fn () => $verifier->verify($signed('20261206T060000Z'), $body, $now),
        );
        $this->assertCognitoException(
            'InvalidSignatureException',
            null,
            fn () => $verifier->verify($signed('20261206T070000Z'), $body, $now),
        );
        $this->assertCognitoException(
            'InvalidSignatureException',
            null,
            fn () => $verifier->verify($signed('20261206T063000Z'), $body . ' ', $now),
        );

        $malformed = $signed('20261206T063000Z')->withHeader('Authorization', 'garbage');
        $this->assertCognitoException(
            'IncompleteSignatureException',
            "Authorization header requires 'Credential' parameter. Authorization header requires 'Signature' parameter. Authorization header requires 'SignedHeaders' parameter.",
            fn () => $verifier->verify($malformed, $body, $now),
        );
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_ADMIN_ACCESS_KEY_ID=AKIAENV');
        putenv('MINICOG_ADMIN_SECRET_ACCESS_KEY=env-secret');
        try {
            $this->assertSame([['accessKeyId' => 'AKIAENV', 'secretAccessKey' => 'env-secret']], Config::fromEnv()->adminCredentials);
        } finally {
            putenv('MINICOG_ADMIN_ACCESS_KEY_ID');
            putenv('MINICOG_ADMIN_SECRET_ACCESS_KEY');
        }
        $this->assertSame([], Config::fromEnv()->adminCredentials);
    }

    // ------------------------------------------------------------------

    private function signedClient(string $accessKeyId, string $secret, string $region = 'ap-northeast-1'): CognitoIdentityProviderClient
    {
        return new CognitoIdentityProviderClient([
            'region' => $region,
            'version' => 'latest',
            'credentials' => ['key' => $accessKeyId, 'secret' => $secret],
            'http_handler' => $this->minicog->httpHandler(),
        ]);
    }

    private function assertCognitoException(string $type, ?string $message, callable $callback): void
    {
        try {
            $callback();
        } catch (CognitoException $e) {
            $this->assertSame($type, $e->type, $e->getMessage());
            if ($message !== null) {
                $this->assertSame($message, $e->getMessage());
            }

            return;
        }
        $this->fail("Expected $type");
    }
}
