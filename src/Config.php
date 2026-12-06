<?php

namespace MiniCog;

/**
 * MiniCog の設定。ユーザープールは 1 つだけ持つ。
 *
 * 配列（JSON 設定ファイル）または環境変数から生成する。
 */
final class Config
{
    /**
     * 管理画面のサインインに使う組み込みのクライアント（adminUi.group を設定したときだけ有効）。
     */
    public const ADMIN_CLIENT_ID = 'minicog-admin';

    /**
     * @param list<array{clientId: string, clientSecret?: string|null, clientName?: string, callbackUrls?: list<string>, logoutUrls?: list<string>, allowedScopes?: list<string>, explicitAuthFlows?: list<string>}> $clients
     *        空なら任意の ClientId を受け付ける（ゆるいモード）。
     *        explicitAuthFlows（ALLOW_USER_SRP_AUTH など）を指定したクライアントは、列挙した認証フローだけを受け付ける。
     * @param list<string> $usernameAttributes email / phone_number をユーザー名として使う場合に指定
     * @param list<string> $aliasAttributes    email / phone_number / preferred_username でのサインインを許可
     * @param array{MinimumLength?: int, RequireUppercase?: bool, RequireLowercase?: bool, RequireNumbers?: bool, RequireSymbols?: bool} $passwordPolicy
     * @param string|null $fixedCode 確認コードを固定値にする（E2E テスト向け）。null ならランダム 6 桁
     * @param string|null $templatesDir 同梱テンプレートを上書きする Twig テンプレートのディレクトリ
     * @param list<string>|null $corsOrigins CORS で許可するオリジン。null ならすべて許可する
     * @param bool $logCodes 確認コードと一時パスワードをログに出すか
     * @param array{algorithm?: string, cost?: int, memory_cost?: int, time_cost?: int, threads?: int} $passwordHashing
     *        パスワードハッシュ。algorithm は bcrypt（既定。コスト 4 で速い）か argon2id。ほかのキーは password_hash() のオプション
     * @param list<array{file?: string, pem?: string, kid?: string}> $signingKeys
     *        トークンの署名鍵。先頭で署名し、2 つめ以降は検証用（SigningKeys 参照）。空なら自動で作って保存先に置く
     * @param array{enabled?: bool, username?: string, password?: string, group?: string} $adminUi
     *        管理画面（/admin）。enabled=false で無効。username / password で Basic 認証、
     *        group でこのプールのグループに入っている人だけを通す（AdminUiMiddleware 参照）
     * @param list<string> $trustedProxies X-Forwarded-For を信頼するプロキシ（IP アドレスまたは CIDR）
     * @param bool $signInLockout 同じユーザーで 5 回続けて失敗したらロックする（Cognito と同じ）
     * @param int|null $ipMaxFailures 15 分間にこの回数より多く失敗した IP アドレスを弾く。null なら弾かない
     * @param list<array{accessKeyId: string, secretAccessKey: string}> $adminCredentials
     *        指定すると、管理系の Cognito API（Admin* など）に SigV4 の署名を必須にする
     * @param array{users?: list<array>, groups?: list<array>} $seed 保存先が空のときに投入するユーザーとグループ（Seeder 参照）
     * @param array{enabled?: bool, required?: bool} $srp SRP 認証（USER_SRP_AUTH）。既定は GMP 拡張があれば有効（SrpStatus 参照）
     */
    public function __construct(
        public readonly string $userPoolId = 'ap-northeast-1_minicog',
        public readonly string $userPoolName = 'MiniCogUserPool',
        public readonly string $baseUrl = 'http://localhost:9229',
        public readonly ?string $issuer = null,
        public readonly array $clients = [],
        public readonly array $usernameAttributes = [],
        public readonly array $aliasAttributes = [],
        public readonly array $passwordPolicy = ['MinimumLength' => 8],
        public readonly ?string $fixedCode = null,
        public readonly int $accessTokenTtl = 3600,
        public readonly int $idTokenTtl = 3600,
        public readonly int $refreshTokenTtl = 2592000,
        public readonly ?string $templatesDir = null,
        public readonly array $srp = [],
        public readonly array $seed = [],
        public readonly ?array $corsOrigins = null,
        public readonly bool $logCodes = true,
        public readonly array $adminCredentials = [],
        public readonly array $passwordHashing = [],
        public readonly array $trustedProxies = [],
        public readonly bool $signInLockout = true,
        public readonly ?int $ipMaxFailures = null,
        public readonly array $signingKeys = [],
        public readonly array $adminUi = [],
    ) {
    }

    public static function fromArray(array $config): self
    {
        $known = [
            'userPoolId', 'userPoolName', 'baseUrl', 'issuer', 'clients', 'usernameAttributes',
            'aliasAttributes', 'passwordPolicy', 'fixedCode', 'accessTokenTtl', 'idTokenTtl', 'refreshTokenTtl',
            'templatesDir', 'srp', 'seed', 'corsOrigins', 'logCodes', 'adminCredentials', 'passwordHashing', 'trustedProxies', 'signInLockout', 'ipMaxFailures', 'signingKeys', 'adminUi',
        ];

        return new self(...array_intersect_key($config, array_flip($known)));
    }

    /**
     * MINICOG_CONFIG（JSON ファイル）を読み、個別の環境変数で上書きする。
     */
    public static function fromEnv(): self
    {
        $config = [];

        $file = getenv('MINICOG_CONFIG');
        if ($file !== false && $file !== '') {
            $json = @file_get_contents($file);
            if ($json === false) {
                throw new \RuntimeException("Cannot read MINICOG_CONFIG: $file");
            }
            $config = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        }

        $env = [
            'MINICOG_USER_POOL_ID' => 'userPoolId',
            'MINICOG_BASE_URL' => 'baseUrl',
            'MINICOG_ISSUER' => 'issuer',
            'MINICOG_FIXED_CODE' => 'fixedCode',
            'MINICOG_TEMPLATES_DIR' => 'templatesDir',
        ];
        foreach ($env as $name => $key) {
            $value = getenv($name);
            if ($value !== false && $value !== '') {
                $config[$key] = $value;
            }
        }

        $origins = getenv('MINICOG_CORS_ORIGINS');
        if ($origins !== false && $origins !== '') {
            $config['corsOrigins'] = $origins === '*' ? null : array_values(array_filter(array_map('trim', explode(',', $origins))));
        }
        $accessKeyId = getenv('MINICOG_ADMIN_ACCESS_KEY_ID');
        $secretAccessKey = getenv('MINICOG_ADMIN_SECRET_ACCESS_KEY');
        if ($accessKeyId !== false && $accessKeyId !== '' && $secretAccessKey !== false && $secretAccessKey !== '') {
            $config['adminCredentials'] = [
                ...$config['adminCredentials'] ?? [],
                ['accessKeyId' => $accessKeyId, 'secretAccessKey' => $secretAccessKey],
            ];
        }
        $hash = getenv('MINICOG_PASSWORD_HASH');
        if ($hash !== false && $hash !== '') {
            $config['passwordHashing']['algorithm'] = $hash;
        }
        $keyFile = getenv('MINICOG_SIGNING_KEY_FILE');
        $keyPem = getenv('MINICOG_SIGNING_KEY');
        $previousFile = getenv('MINICOG_PREVIOUS_SIGNING_KEY_FILE');
        if (($keyFile !== false && $keyFile !== '') || ($keyPem !== false && $keyPem !== '')) {
            $config['signingKeys'] = [$keyFile !== false && $keyFile !== '' ? ['file' => $keyFile] : ['pem' => $keyPem]];
            if ($previousFile !== false && $previousFile !== '') {
                $config['signingKeys'][] = ['file' => $previousFile];
            }
        }
        foreach (['MINICOG_ADMIN_USERNAME' => 'username', 'MINICOG_ADMIN_PASSWORD' => 'password', 'MINICOG_ADMIN_GROUP' => 'group'] as $name => $key) {
            $value = getenv($name);
            if ($value !== false && $value !== '') {
                $config['adminUi'][$key] = $value;
            }
        }
        $adminUiEnabled = getenv('MINICOG_ADMIN_UI');
        if ($adminUiEnabled !== false && $adminUiEnabled !== '') {
            $config['adminUi']['enabled'] = filter_var($adminUiEnabled, FILTER_VALIDATE_BOOL);
        }
        $proxies = getenv('MINICOG_TRUSTED_PROXIES');
        if ($proxies !== false && $proxies !== '') {
            $config['trustedProxies'] = array_values(array_filter(array_map('trim', explode(',', $proxies))));
        }
        $lockout = getenv('MINICOG_SIGN_IN_LOCKOUT');
        if ($lockout !== false && $lockout !== '') {
            $config['signInLockout'] = filter_var($lockout, FILTER_VALIDATE_BOOL);
        }
        $ipMax = getenv('MINICOG_IP_MAX_FAILURES');
        if ($ipMax !== false && $ipMax !== '') {
            $config['ipMaxFailures'] = (int) $ipMax > 0 ? (int) $ipMax : null;
        }
        $logCodes = getenv('MINICOG_LOG_CODES');
        if ($logCodes !== false && $logCodes !== '') {
            $config['logCodes'] = filter_var($logCodes, FILTER_VALIDATE_BOOL);
        }

        foreach (['MINICOG_SRP' => 'enabled', 'MINICOG_SRP_REQUIRED' => 'required'] as $name => $key) {
            $value = getenv($name);
            if ($value !== false && $value !== '') {
                $config['srp'][$key] = filter_var($value, FILTER_VALIDATE_BOOL);
            }
        }

        return self::fromArray($config);
    }

    public function region(): string
    {
        return explode('_', $this->userPoolId, 2)[0];
    }

    public function issuer(): string
    {
        return $this->issuer ?? rtrim($this->baseUrl, '/') . '/' . $this->userPoolId;
    }

    /**
     * Cookie の属性。ベース URL が https なら Secure を付ける。
     */
    public function cookieAttributes(string $path = '/'): string
    {
        $attributes = "Path=$path; HttpOnly; SameSite=Lax";

        return str_starts_with(strtolower($this->baseUrl), 'https://') ? "$attributes; Secure" : $attributes;
    }

    /**
     * CORS でこのオリジンを許可するか。
     */
    public function allowsOrigin(string $origin): bool
    {
        return $this->corsOrigins === null || in_array($origin, $this->corsOrigins, true);
    }

    /**
     * password_hash() に渡すアルゴリズムとオプション。
     *
     * @return array{0: string, 1: array}
     * @throws \RuntimeException 未知のアルゴリズム、または argon2id が使えない PHP の場合
     */
    public function passwordAlgorithm(): array
    {
        $options = $this->passwordHashing;
        $algorithm = $options['algorithm'] ?? 'bcrypt';
        unset($options['algorithm']);

        return match ($algorithm) {
            // ローカル開発とテスト向けに、既定のコストは最小にして速くする
            'bcrypt' => [PASSWORD_BCRYPT, $options + ['cost' => 4]],
            'argon2id' => defined('PASSWORD_ARGON2ID')
                ? [PASSWORD_ARGON2ID, $options]
                : throw new \RuntimeException('passwordHashing.algorithm is argon2id, but this PHP does not support it (build PHP with --with-password-argon2).'),
            default => throw new \RuntimeException("Unknown passwordHashing.algorithm: $algorithm (bcrypt or argon2id)"),
        };
    }

    public function url(string $path): string
    {
        return rtrim($this->baseUrl, '/') . $path;
    }

    /**
     * クライアント設定を返す。clients が空のときは任意の ClientId を秘密鍵なしのクライアントとして扱う。
     */
    public function adminUiEnabled(): bool
    {
        return (bool) ($this->adminUi['enabled'] ?? true);
    }

    /**
     * @return array{username: string, password: string}|null
     */
    public function adminBasicAuth(): ?array
    {
        $username = (string) ($this->adminUi['username'] ?? '');
        $password = (string) ($this->adminUi['password'] ?? '');

        return $username !== '' && $password !== '' ? ['username' => $username, 'password' => $password] : null;
    }

    public function adminGroup(): ?string
    {
        $group = (string) ($this->adminUi['group'] ?? '');

        return $group === '' ? null : $group;
    }

    public function client(string $clientId): ?array
    {
        if ($clientId === self::ADMIN_CLIENT_ID && $this->adminGroup() !== null) {
            return [
                'clientId' => self::ADMIN_CLIENT_ID,
                'clientName' => 'MiniCog admin',
                'clientSecret' => null,
                'callbackUrls' => [$this->url('/admin')],
                'logoutUrls' => [$this->url('/admin')],
                'allowedScopes' => ['openid'],
            ];
        }

        if ($this->clients === []) {
            return ['clientId' => $clientId, 'clientSecret' => null];
        }

        foreach ($this->clients as $client) {
            if (($client['clientId'] ?? null) === $clientId) {
                return $client + ['clientSecret' => null];
            }
        }

        return null;
    }
}
