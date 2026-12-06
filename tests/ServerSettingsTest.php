<?php

namespace MiniCog\Tests;

use GuzzleHttp\Psr7\ServerRequest;
use MiniCog\Config;
use MiniCog\MiniCog;
use MiniCog\Storage\MemoryStorage;
use MiniCog\Storage\StorageFactory;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\AbstractLogger;

/**
 * 共有環境・本番向けの設定（Cookie、CORS、確認コードのログ、保存先）。
 */
final class ServerSettingsTest extends TestCase
{
    public function testSecureCookieWhenBaseUrlIsHttps(): void
    {
        $this->boot(['baseUrl' => 'https://idp.example.com']);
        $this->minicog->createConfirmedUser('alice', 'password123');

        $cookie = $this->loginOnPage()->getHeaderLine('Set-Cookie');
        $this->assertStringContainsString('minicog_session=', $cookie);
        $this->assertStringContainsString('; Secure', $cookie);
        $this->assertStringContainsString('HttpOnly', $cookie);

        $logout = $this->request('GET', '/logout');
        $this->assertStringContainsString('Max-Age=0', $logout->getHeaderLine('Set-Cookie'));
        $this->assertStringContainsString('; Secure', $logout->getHeaderLine('Set-Cookie'));

        // 管理画面のフラッシュメッセージの Cookie も同じ
        $admin = $this->request('POST', '/admin/users', ['username' => '']);
        $this->assertStringContainsString('; Secure', $admin->getHeaderLine('Set-Cookie'));
    }

    public function testNoSecureCookieWhenBaseUrlIsHttp(): void
    {
        $this->boot();
        $this->minicog->createConfirmedUser('alice', 'password123');

        $this->assertStringNotContainsString('Secure', $this->loginOnPage()->getHeaderLine('Set-Cookie'));
    }

    public function testCorsAllowsAnyOriginByDefault(): void
    {
        $this->boot();

        $this->assertSame('https://anywhere.example', $this->preflight('https://anywhere.example')->getHeaderLine('Access-Control-Allow-Origin'));
    }

    public function testCorsOrigins(): void
    {
        $this->boot(['corsOrigins' => ['https://app.example.com']]);

        $allowed = $this->preflight('https://app.example.com');
        $this->assertSame('https://app.example.com', $allowed->getHeaderLine('Access-Control-Allow-Origin'));
        $this->assertSame('true', $allowed->getHeaderLine('Access-Control-Allow-Credentials'));

        $denied = $this->preflight('https://evil.example');
        $this->assertFalse($denied->hasHeader('Access-Control-Allow-Origin'));
    }

    public function testLogCodes(): void
    {
        foreach ([true, false] as $logCodes) {
            $logger = new class extends AbstractLogger {
                public array $messages = [];

                public function log($level, string|\Stringable $message, array $context = []): void
                {
                    $this->messages[] = (string) $message;
                }
            };
            $this->minicog = new MiniCog(
                Config::fromArray(['userPoolId' => self::POOL_ID, 'logCodes' => $logCodes]),
                new MemoryStorage(),
                $logger,
            );
            $this->minicog->handle($this->api('SignUp', ['ClientId' => self::CLIENT_ID, 'Username' => 'bob', 'Password' => 'password123']));
            $this->minicog->handle($this->api('AdminCreateUser', ['UserPoolId' => self::POOL_ID, 'Username' => 'carol']));

            $logged = implode("\n", $logger->messages);
            if ($logCodes) {
                $this->assertStringContainsString('SignUp code', $logged);
                $this->assertStringContainsString('temporary password', $logged);
            } else {
                $this->assertStringNotContainsString('SignUp code', $logged);
                $this->assertStringNotContainsString('temporary password', $logged);
            }
        }
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_CORS_ORIGINS=https://a.example, https://b.example');
        putenv('MINICOG_LOG_CODES=0');
        try {
            $config = Config::fromEnv();
            $this->assertSame(['https://a.example', 'https://b.example'], $config->corsOrigins);
            $this->assertFalse($config->logCodes);

            putenv('MINICOG_CORS_ORIGINS=*');
            $this->assertNull(Config::fromEnv()->corsOrigins);
        } finally {
            putenv('MINICOG_CORS_ORIGINS');
            putenv('MINICOG_LOG_CODES');
        }

        $config = Config::fromEnv();
        $this->assertNull($config->corsOrigins);
        $this->assertTrue($config->logCodes);
    }

    public function testCrossSiteFormSubmissionIsRejected(): void
    {
        $this->boot(['baseUrl' => 'https://idp.example.com']);
        $this->minicog->createConfirmedUser('alice', 'password123');
        $params = json_encode(['response_type' => 'code', 'client_id' => 'web', 'redirect_uri' => 'http://localhost:3000/cb', 'scope' => 'openid']);
        $form = ['params' => $params, 'username' => 'alice', 'password' => 'password123'];

        // 別サイトから
        $this->assertSame(403, $this->formPost('/login', $form, ['Origin' => 'https://evil.example', 'Host' => 'idp.example.com'])->getStatusCode());
        $this->assertSame(403, $this->formPost('/login', $form, ['Sec-Fetch-Site' => 'cross-site', 'Host' => 'idp.example.com'])->getStatusCode());
        $this->assertSame(403, $this->formPost('/admin/users', ['username' => 'x'], ['Origin' => 'https://evil.example', 'Host' => 'idp.example.com'])->getStatusCode());
        $this->assertSame(403, $this->formPost('/admin/reset', [], ['Origin' => 'null', 'Host' => 'idp.example.com'])->getStatusCode());

        // 同じサイトから（ベース URL、またはリクエストの Host と一致）
        $this->assertSame(302, $this->formPost('/login', $form, ['Origin' => 'https://idp.example.com', 'Host' => 'idp.example.com', 'Sec-Fetch-Site' => 'same-origin'])->getStatusCode());
        $this->assertSame(302, $this->formPost('/login', $form, ['Origin' => 'http://minicog.internal:9229', 'Host' => 'minicog.internal:9229'])->getStatusCode());
        $this->assertSame(303, $this->formPost('/admin/users', ['username' => ''], ['Origin' => 'https://idp.example.com:443', 'Host' => 'idp.example.com'])->getStatusCode());
        // ブラウザ以外（ヘッダーなし）
        $this->assertSame(302, $this->formPost('/login', $form)->getStatusCode());

        // トークンエンドポイントは SPA から別オリジンで呼ばれるので対象外
        $token = $this->formPost('/oauth2/token', ['grant_type' => 'authorization_code', 'code' => 'x', 'client_id' => 'web'], ['Origin' => 'https://app.example.com']);
        $this->assertNotSame(403, $token->getStatusCode());
    }

    public function testServerRejectsMemoryStorage(): void
    {
        putenv('MINICOG_STORAGE=memory:');
        try {
            $this->expectException(\InvalidArgumentException::class);
            $this->expectExceptionMessage('state is lost on every request');
            StorageFactory::fromEnv('/tmp/unused.json');
        } finally {
            putenv('MINICOG_STORAGE');
        }
    }

    public function testInProcessAllowsMemoryStorage(): void
    {
        $this->assertInstanceOf(MemoryStorage::class, StorageFactory::fromDsn('memory:'));
        $this->assertInstanceOf(MemoryStorage::class, MiniCog::create(['storage' => 'memory:'])->storage);
    }

    // ------------------------------------------------------------------

    private function loginOnPage(): ResponseInterface
    {
        $params = ['response_type' => 'code', 'client_id' => 'web', 'redirect_uri' => 'http://localhost:3000/cb', 'scope' => 'openid'];

        return $this->request('POST', '/login', ['params' => json_encode($params), 'username' => 'alice', 'password' => 'password123']);
    }

    private function preflight(string $origin): ResponseInterface
    {
        return $this->minicog->handle(new ServerRequest('OPTIONS', 'http://localhost:9229/', [
            'Origin' => $origin,
            'Access-Control-Request-Headers' => 'content-type,x-amz-target',
        ]));
    }

    private function request(string $method, string $path, array $form = []): ResponseInterface
    {
        return $this->minicog->handle(new ServerRequest(
            $method,
            'http://localhost:9229' . $path,
            ['Content-Type' => 'application/x-www-form-urlencoded'],
            http_build_query($form),
        ));
    }

    private function formPost(string $path, array $form, array $headers = []): ResponseInterface
    {
        return $this->minicog->handle(new ServerRequest(
            'POST',
            'http://localhost:9229' . $path,
            $headers + ['Content-Type' => 'application/x-www-form-urlencoded'],
            http_build_query($form),
        ));
    }

    private function api(string $operation, array $body): ServerRequest
    {
        return new ServerRequest('POST', 'http://localhost:9229/', [
            'Content-Type' => 'application/x-amz-json-1.1',
            'X-Amz-Target' => "AWSCognitoIdentityProviderService.$operation",
        ], json_encode($body));
    }
}
