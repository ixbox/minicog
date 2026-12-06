<?php

namespace MiniCog\Http;

use Psr\Http\Message\ServerRequestInterface;

/**
 * クライアントの IP アドレスを求める。
 *
 * 直接の接続元（REMOTE_ADDR）が信頼するプロキシ（trustedProxies）なら、X-Forwarded-For を右から見て、
 * 信頼するプロキシ以外で最初に現れたアドレスをクライアントとする。インプロセス利用など REMOTE_ADDR がなければ null。
 */
final class ClientIp
{
    /**
     * @param list<string> $trustedProxies IP アドレスまたは CIDR（例: 10.0.0.0/8、::1）
     */
    public static function resolve(ServerRequestInterface $request, array $trustedProxies): ?string
    {
        $remote = $request->getServerParams()['REMOTE_ADDR'] ?? null;
        if (!is_string($remote) || filter_var($remote, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        if (!self::isTrusted($remote, $trustedProxies)) {
            return $remote;
        }

        $client = $remote;
        $chain = array_map('trim', explode(',', $request->getHeaderLine('X-Forwarded-For')));
        for ($i = count($chain) - 1; $i >= 0; $i--) {
            if (filter_var($chain[$i], FILTER_VALIDATE_IP) === false) {
                break;
            }
            $client = $chain[$i];
            if (!self::isTrusted($client, $trustedProxies)) {
                break;
            }
        }

        return $client;
    }

    /**
     * @param list<string> $ranges
     */
    public static function isTrusted(string $ip, array $ranges): bool
    {
        $address = @inet_pton($ip);
        if ($address === false) {
            return false;
        }

        foreach ($ranges as $range) {
            [$network, $bits] = array_pad(explode('/', trim($range), 2), 2, null);
            $networkAddress = @inet_pton($network);
            if ($networkAddress === false || strlen($networkAddress) !== strlen($address)) {
                continue;
            }
            $bits = $bits === null ? strlen($address) * 8 : (int) $bits;
            $bytes = intdiv($bits, 8);
            $rest = $bits % 8;
            if (substr($address, 0, $bytes) !== substr($networkAddress, 0, $bytes)) {
                continue;
            }
            if ($rest === 0) {
                return true;
            }
            $mask = (0xFF << (8 - $rest)) & 0xFF;
            if ((ord($address[$bytes]) & $mask) === (ord($networkAddress[$bytes]) & $mask)) {
                return true;
            }
        }

        return false;
    }
}
