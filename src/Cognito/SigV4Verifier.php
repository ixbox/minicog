<?php

namespace MiniCog\Cognito;

use Psr\Http\Message\ServerRequestInterface;

/**
 * AWS Signature Version 4 の検証（管理系の Cognito API 用）。
 *
 * 本物の Cognito と同じ例外を投げる:
 *   - 署名がない: MissingAuthenticationTokenException
 *   - Authorization ヘッダーの形式が不正: IncompleteSignatureException
 *   - 時刻のずれが 5 分を超える、スコープが違う、署名が一致しない: InvalidSignatureException
 *   - 知らないアクセスキー: UnrecognizedClientException
 */
final class SigV4Verifier
{
    private const ALGORITHM = 'AWS4-HMAC-SHA256';
    private const SERVICE = 'cognito-idp';
    private const MAX_SKEW = 300;

    /**
     * @param array<string, string> $credentials アクセスキー ID → シークレットアクセスキー
     */
    public function __construct(
        private readonly array $credentials,
        private readonly string $region,
    ) {
    }

    /**
     * @param array{accessKeyId?: string, secretAccessKey?: string}[] $list 設定の adminCredentials
     */
    public static function fromList(array $list, string $region): ?self
    {
        $credentials = [];
        foreach ($list as $entry) {
            if (($entry['accessKeyId'] ?? '') !== '' && ($entry['secretAccessKey'] ?? '') !== '') {
                $credentials[$entry['accessKeyId']] = $entry['secretAccessKey'];
            }
        }

        return $credentials === [] ? null : new self($credentials, $region);
    }

    /**
     * @param int|null $now テストで現在時刻を固定するときだけ指定する
     * @throws CognitoException 検証に失敗した場合
     */
    public function verify(ServerRequestInterface $request, string $body, ?int $now = null): void
    {
        $now ??= time();
        $authorization = $request->getHeaderLine('Authorization');
        if ($authorization === '') {
            throw new CognitoException('MissingAuthenticationTokenException', 'Missing Authentication Token');
        }

        [$credential, $signedHeaders, $signature] = self::parseAuthorization($authorization);
        $amzDate = $request->getHeaderLine('X-Amz-Date');
        if ($amzDate === '' && $request->getHeaderLine('Date') !== '') {
            $amzDate = gmdate('Ymd\THis\Z', (int) strtotime($request->getHeaderLine('Date')));
        }
        if ($amzDate === '') {
            throw new CognitoException('IncompleteSignatureException', "Authorization header requires existence of either a 'X-Amz-Date' or a 'Date' header.");
        }

        $time = \DateTimeImmutable::createFromFormat('Ymd\THis\Z', $amzDate, new \DateTimeZone('UTC'));
        if ($time === false) {
            throw new CognitoException('IncompleteSignatureException', "Date must be in ISO-8601 'basic format'. Got '$amzDate'.");
        }
        self::assertFresh($time->getTimestamp(), $amzDate, $now);

        $parts = explode('/', $credential);
        if (count($parts) !== 5 || $parts[4] !== 'aws4_request') {
            throw new CognitoException('IncompleteSignatureException', "Credential should be scoped to a valid region, not '{$credential}'.");
        }
        [$accessKeyId, $date, $region, $service] = $parts;
        if ($date !== substr($amzDate, 0, 8)) {
            throw new CognitoException('InvalidSignatureException', "Date in Credential scope does not match YYYYMMDD from ISO-8601 version of date from HTTP: '$date' != '" . substr($amzDate, 0, 8) . "', from '$amzDate'.");
        }
        if ($service !== self::SERVICE) {
            throw new CognitoException('InvalidSignatureException', "Credential should be scoped to correct service: '" . self::SERVICE . "'.");
        }
        if ($region !== $this->region) {
            throw new CognitoException('InvalidSignatureException', "Credential should be scoped to a valid region, not '$region'.");
        }

        $secret = $this->credentials[$accessKeyId] ?? null;
        if ($secret === null) {
            throw new CognitoException('UnrecognizedClientException', 'The security token included in the request is invalid.');
        }

        $expected = self::signature($request, $body, $signedHeaders, $amzDate, "$date/$region/$service/aws4_request", $secret);
        if (!hash_equals($expected, strtolower($signature))) {
            throw new CognitoException(
                'InvalidSignatureException',
                'The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.',
            );
        }
    }

    /**
     * 署名を計算する（テストで署名付きのリクエストを作るときにも使う）。
     *
     * @param list<string> $signedHeaders 小文字のヘッダー名
     */
    public static function signature(
        ServerRequestInterface $request,
        string $body,
        array $signedHeaders,
        string $amzDate,
        string $scope,
        string $secret,
    ): string {
        $headers = '';
        foreach ($signedHeaders as $name) {
            $values = array_map(fn ($value) => preg_replace('/\s+/', ' ', trim($value)), $request->getHeader($name));
            $headers .= $name . ':' . implode(',', $values) . "\n";
        }

        $uri = $request->getUri();
        $path = $uri->getPath() === '' ? '/' : $uri->getPath();
        $path = implode('/', array_map(fn ($segment) => rawurlencode(rawurldecode($segment)), explode('/', $path)));

        parse_str($uri->getQuery(), $query);
        ksort($query);
        $canonicalQuery = implode('&', array_map(
            fn ($key, $value) => rawurlencode((string) $key) . '=' . rawurlencode((string) $value),
            array_keys($query),
            $query,
        ));

        $payloadHash = $request->getHeaderLine('X-Amz-Content-Sha256') ?: hash('sha256', $body);
        $canonical = implode("\n", [
            $request->getMethod(),
            $path,
            $canonicalQuery,
            $headers,
            implode(';', $signedHeaders),
            $payloadHash,
        ]);
        $stringToSign = implode("\n", [self::ALGORITHM, $amzDate, $scope, hash('sha256', $canonical)]);

        [$date, $region, $service] = explode('/', $scope);
        $key = hash_hmac('sha256', $date, 'AWS4' . $secret, true);
        $key = hash_hmac('sha256', $region, $key, true);
        $key = hash_hmac('sha256', $service, $key, true);
        $key = hash_hmac('sha256', 'aws4_request', $key, true);

        return hash_hmac('sha256', $stringToSign, $key);
    }

    /**
     * @return array{0: string, 1: list<string>, 2: string} Credential, SignedHeaders, Signature
     */
    private static function parseAuthorization(string $authorization): array
    {
        $params = [];
        if (str_starts_with($authorization, self::ALGORITHM . ' ')) {
            foreach (explode(',', substr($authorization, strlen(self::ALGORITHM) + 1)) as $part) {
                [$name, $value] = array_pad(explode('=', trim($part), 2), 2, null);
                if ($value !== null) {
                    $params[$name] = $value;
                }
            }
        }

        $missing = [];
        foreach (['Credential', 'Signature', 'SignedHeaders'] as $name) {
            if (($params[$name] ?? '') === '') {
                $missing[] = "Authorization header requires '$name' parameter.";
            }
        }
        if ($missing !== []) {
            throw new CognitoException('IncompleteSignatureException', implode(' ', $missing));
        }

        return [$params['Credential'], explode(';', strtolower($params['SignedHeaders'])), $params['Signature']];
    }

    private static function assertFresh(int $time, string $amzDate, int $now): void
    {
        $format = fn (int $t) => gmdate('Ymd\THis\Z', $t);
        if ($time < $now - self::MAX_SKEW) {
            throw new CognitoException('InvalidSignatureException', sprintf(
                'Signature expired: %s is now earlier than %s (%s - 5 min.)',
                $amzDate,
                $format($now - self::MAX_SKEW),
                $format($now),
            ));
        }
        if ($time > $now + self::MAX_SKEW) {
            throw new CognitoException('InvalidSignatureException', sprintf(
                'Signature not yet current: %s is still later than %s (%s + 5 min.)',
                $amzDate,
                $format($now + self::MAX_SKEW),
                $format($now),
            ));
        }
    }
}
