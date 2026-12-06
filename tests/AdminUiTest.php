<?php

namespace MiniCog\Tests;

use GuzzleHttp\Psr7\ServerRequest;
use MiniCog\Config;
use Psr\Http\Message\ResponseInterface;

/**
 * 管理画面のアプリ側の認証（無効化、Basic 認証、グループ判定）。
 */
final class AdminUiTest extends TestCase
{
    public function testOpenByDefault(): void
    {
        $this->boot();
        $this->assertSame(200, $this->get('/admin/users')->getStatusCode());
    }

    public function testDisabled(): void
    {
        $this->boot(['adminUi' => ['enabled' => false]]);

        $this->assertSame(404, $this->get('/admin/users')->getStatusCode());
        $this->assertSame(404, $this->get('/admin/settings')->getStatusCode());
        // ログイン画面と API はそのまま
        $this->assertSame(200, $this->get('/health')->getStatusCode());
        $this->minicog->createConfirmedUser('alice', 'password123');
        $this->assertArrayHasKey('AccessToken', $this->login('alice', 'password123'));
    }

    public function testBasicAuth(): void
    {
        $this->boot(['adminUi' => ['username' => 'admin', 'password' => 's3cret']]);

        $denied = $this->get('/admin/users');
        $this->assertSame(401, $denied->getStatusCode());
        $this->assertStringStartsWith('Basic realm="MiniCog admin"', $denied->getHeaderLine('WWW-Authenticate'));
        $this->assertSame(401, $this->get('/admin/users', ['Authorization' => self::basic('admin', 'wrong')])->getStatusCode());
        $this->assertSame(401, $this->get('/admin/users', ['Authorization' => self::basic('root', 's3cret')])->getStatusCode());
        $this->assertSame(200, $this->get('/admin/users', ['Authorization' => self::basic('admin', 's3cret')])->getStatusCode());
    }

    public function testGroupSignIn(): void
    {
        $this->boot(['adminUi' => ['group' => 'minicog-admins'], 'clients' => [['clientId' => 'web']]]);
        $this->minicog->createConfirmedUser('alice', 'password123');
        $this->minicog->createConfirmedUser('bob', 'password123');
        $this->minicog->users->createGroup('minicog-admins', []);
        $this->minicog->users->setMembership('alice', 'minicog-admins', true);

        // 未サインインなら、組み込みのクライアントでログイン画面へ送る
        $redirect = $this->get('/admin/users');
        $this->assertSame(302, $redirect->getStatusCode());
        $location = $redirect->getHeaderLine('Location');
        $this->assertStringStartsWith('/oauth2/authorize?', $location);
        parse_str(parse_url($location, PHP_URL_QUERY), $params);
        $this->assertSame(Config::ADMIN_CLIENT_ID, $params['client_id']);
        $this->assertSame(200, $this->get($location)->getStatusCode());
        $this->assertSame(401, $this->post('/admin/users', ['username' => 'x'])->getStatusCode());

        // グループに入っている人は使える
        $cookie = $this->signIn($params, 'alice');
        $this->assertSame(200, $this->get('/admin/users', ['Cookie' => $cookie])->getStatusCode());

        // 入っていない人は 403
        $cookie = $this->signIn($params, 'bob');
        $forbidden = $this->get('/admin/users', ['Cookie' => $cookie]);
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('minicog-admins', (string) $forbidden->getBody());
    }

    public function testBasicAuthAsBreakGlassWithGroup(): void
    {
        $this->boot(['adminUi' => ['group' => 'minicog-admins', 'username' => 'admin', 'password' => 's3cret']]);

        $this->assertSame(302, $this->get('/admin/users')->getStatusCode(), '通常はログイン画面へ');
        $this->assertSame(401, $this->get('/admin/basic')->getStatusCode());
        $entered = $this->get('/admin/basic', ['Authorization' => self::basic('admin', 's3cret')]);
        $this->assertSame(303, $entered->getStatusCode());
        $this->assertSame(200, $this->get('/admin/users', ['Authorization' => self::basic('admin', 's3cret')])->getStatusCode());
    }

    public function testAdminClientExistsOnlyWithGroup(): void
    {
        $this->boot(['clients' => [['clientId' => 'web']]]);
        $this->assertNull($this->minicog->config->client(Config::ADMIN_CLIENT_ID));

        $this->boot(['clients' => [['clientId' => 'web']], 'adminUi' => ['group' => 'ops']]);
        $this->assertSame(['http://localhost:9229/admin'], $this->minicog->config->client(Config::ADMIN_CLIENT_ID)['callbackUrls']);
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_ADMIN_UI=0');
        putenv('MINICOG_ADMIN_USERNAME=admin');
        putenv('MINICOG_ADMIN_PASSWORD=pw');
        putenv('MINICOG_ADMIN_GROUP=ops');
        try {
            $config = Config::fromEnv();
            $this->assertFalse($config->adminUiEnabled());
            $this->assertSame(['username' => 'admin', 'password' => 'pw'], $config->adminBasicAuth());
            $this->assertSame('ops', $config->adminGroup());
        } finally {
            foreach (['MINICOG_ADMIN_UI', 'MINICOG_ADMIN_USERNAME', 'MINICOG_ADMIN_PASSWORD', 'MINICOG_ADMIN_GROUP'] as $name) {
                putenv($name);
            }
        }
    }

    // ------------------------------------------------------------------

    /**
     * ログイン画面でサインインし、セッション Cookie を返す。
     */
    private function signIn(array $params, string $username): string
    {
        $login = $this->post('/login', ['params' => json_encode($params), 'username' => $username, 'password' => 'password123']);
        $this->assertSame(302, $login->getStatusCode());
        $this->assertStringStartsWith('http://localhost:9229/admin?code=', $login->getHeaderLine('Location'));

        return explode(';', $login->getHeaderLine('Set-Cookie'))[0];
    }

    private static function basic(string $username, string $password): string
    {
        return 'Basic ' . base64_encode("$username:$password");
    }

    private function get(string $path, array $headers = []): ResponseInterface
    {
        $request = new ServerRequest('GET', 'http://localhost:9229' . $path, $headers);
        if (isset($headers['Cookie'])) {
            [$name, $value] = explode('=', $headers['Cookie'], 2);
            $request = $request->withCookieParams([$name => $value]);
        }

        return $this->minicog->handle($request);
    }

    private function post(string $path, array $form): ResponseInterface
    {
        return $this->minicog->handle(new ServerRequest('POST', 'http://localhost:9229' . $path, [
            'Content-Type' => 'application/x-www-form-urlencoded',
        ], http_build_query($form)));
    }
}
