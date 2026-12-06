<?php

namespace MiniCog\Http\Middleware;

use GuzzleHttp\Psr7\Response;
use MiniCog\Config;
use MiniCog\Http\Json;
use MiniCog\Storage\Storage;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * 管理画面（/admin 以下）のアプリ側の認証。本番ではリバースプロキシでの制限と組み合わせる（多層防御）。
 *
 *   - adminUi.enabled = false: 管理画面を 404 にする
 *   - adminUi.group: このプールのグループに入っているユーザーだけを通す。未サインインならログイン画面へ送る
 *     （組み込みのクライアント minicog-admin を使う）
 *   - adminUi.username / password: Basic 認証。group と併用した場合は非常用で、/admin/basic から入る
 *   - どれも設定しなければ、今までどおり認証なし
 */
final class AdminUiMiddleware implements MiddlewareInterface
{
    private const SESSION_COOKIE = 'minicog_session';
    private const REALM = 'MiniCog admin';

    public function __construct(
        private readonly Config $config,
        private readonly Storage $storage,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        if ($path !== '/admin' && !str_starts_with($path, '/admin/')) {
            return $handler->handle($request);
        }
        if (!$this->config->adminUiEnabled()) {
            return Json::response(['error' => 'Not Found'], 404);
        }

        $basic = $this->config->adminBasicAuth();
        $group = $this->config->adminGroup();
        if ($basic === null && $group === null) {
            return $handler->handle($request);
        }

        if ($basic !== null && self::basicMatches($request, $basic)) {
            return $path === '/admin/basic' ? new Response(303, ['Location' => '/admin/users']) : $handler->handle($request);
        }
        if ($basic !== null && ($group === null || $path === '/admin/basic')) {
            return self::basicChallenge();
        }

        $username = $this->sessionUsername($request);
        if ($username !== null && in_array($group, array_column($this->storage->groups()->groupsOf($username), 'name'), true)) {
            return $handler->handle($request);
        }
        if ($username !== null) {
            return self::page(403, '管理画面を使う権限がありません', "グループ「{$group}」に入っているユーザーだけが使えます。"
                . '<a href="/logout?' . htmlspecialchars(http_build_query(['client_id' => Config::ADMIN_CLIENT_ID, 'logout_uri' => $this->config->url('/admin')]), ENT_QUOTES) . '">別のユーザーでサインインする</a>');
        }
        if ($request->getMethod() !== 'GET') {
            return self::page(401, 'サインインが必要です', '<a href="/admin">サインインする</a>');
        }

        return new Response(302, ['Location' => '/oauth2/authorize?' . http_build_query([
            'response_type' => 'code',
            'client_id' => Config::ADMIN_CLIENT_ID,
            'redirect_uri' => $this->config->url('/admin'),
            'scope' => 'openid',
        ])]);
    }

    private function sessionUsername(ServerRequestInterface $request): ?string
    {
        $cookie = $request->getCookieParams()[self::SESSION_COOKIE] ?? null;
        if (!is_string($cookie) || $cookie === '') {
            return null;
        }
        $session = $this->storage->webSessions()->get($cookie);
        if ($session === null) {
            return null;
        }
        $user = $this->storage->users()->findByUsername($session['username']);

        return $user !== null && $user['enabled'] ? $user['username'] : null;
    }

    /**
     * @param array{username: string, password: string} $basic
     */
    private static function basicMatches(ServerRequestInterface $request, array $basic): bool
    {
        $header = $request->getHeaderLine('Authorization');
        if (!str_starts_with($header, 'Basic ')) {
            return false;
        }
        [$username, $password] = array_pad(explode(':', (string) base64_decode(substr($header, 6), true), 2), 2, '');

        // 長さの違いで時間差が出ないよう、ハッシュどうしを比べる（ユーザー名とパスワードの両方を必ず比べる）
        $usernameMatches = hash_equals(hash('sha256', $basic['username']), hash('sha256', $username));
        $passwordMatches = hash_equals(hash('sha256', $basic['password']), hash('sha256', $password));

        return $usernameMatches && $passwordMatches;
    }

    private static function basicChallenge(): ResponseInterface
    {
        return self::page(401, 'サインインが必要です', '管理者のユーザー名とパスワードを入力してください。')
            ->withHeader('WWW-Authenticate', 'Basic realm="' . self::REALM . '", charset="UTF-8"');
    }

    private static function page(int $status, string $title, string $html): ResponseInterface
    {
        $title = htmlspecialchars($title, ENT_QUOTES);

        return new Response($status, ['Content-Type' => 'text/html; charset=utf-8'], "<!DOCTYPE html>\n<html lang=\"ja\"><head><meta charset=\"utf-8\"><title>$title - MiniCog</title></head>"
            . "<body><h1>$title</h1><p>$html</p></body></html>\n");
    }
}
