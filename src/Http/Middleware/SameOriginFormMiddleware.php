<?php

namespace MiniCog\Http\Middleware;

use GuzzleHttp\Psr7\Response;
use MiniCog\Config;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * ログイン画面と管理画面への、別サイトからのフォーム送信（CSRF）を弾く。
 *
 * ブラウザが付ける Sec-Fetch-Site / Origin で判定する。
 *   - Sec-Fetch-Site が cross-site なら弾く
 *   - Origin があり、リクエストの Host とも MINICOG_BASE_URL とも一致しなければ弾く
 * どちらのヘッダーもない（ブラウザ以外からの）リクエストは通す。
 *
 * 対象は POST /login と POST /admin/*。/oauth2/token などは SPA から別オリジンで呼ばれるので対象外。
 */
final class SameOriginFormMiddleware implements MiddlewareInterface
{
    public function __construct(private readonly Config $config)
    {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($request->getMethod() !== 'POST' || !self::isFormPath($request->getUri()->getPath())) {
            return $handler->handle($request);
        }

        if (strtolower($request->getHeaderLine('Sec-Fetch-Site')) === 'cross-site' || !$this->originAllowed($request)) {
            return new Response(403, ['Content-Type' => 'text/plain; charset=utf-8'], "Cross-site form submission is not allowed.\n");
        }

        return $handler->handle($request);
    }

    private static function isFormPath(string $path): bool
    {
        return $path === '/login' || $path === '/admin' || str_starts_with($path, '/admin/');
    }

    private function originAllowed(ServerRequestInterface $request): bool
    {
        $origin = $request->getHeaderLine('Origin');
        if ($origin === '') {
            return true;
        }

        $allowed = [self::authority($this->config->baseUrl)];
        $host = strtolower($request->getHeaderLine('Host'));
        if ($host !== '') {
            $allowed[] = $host;
        }

        return in_array(self::authority($origin), $allowed, true);
    }

    /**
     * URL の host[:port]（既定のポートは省く）。
     */
    private static function authority(string $url): ?string
    {
        $parts = parse_url($url);
        if (!isset($parts['host'])) {
            return null;
        }
        $port = $parts['port'] ?? null;
        $default = ['http' => 80, 'https' => 443][strtolower($parts['scheme'] ?? '')] ?? null;

        return strtolower($parts['host']) . ($port !== null && $port !== $default ? ":$port" : '');
    }
}
