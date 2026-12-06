<?php

namespace MiniCog;

use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use MiniCog\Cognito\CognitoService;
use MiniCog\Cognito\UserPool;
use MiniCog\Http\App;
use MiniCog\Srp\SrpServer;
use MiniCog\Srp\SrpStatus;
use MiniCog\Storage\FileStorage;
use MiniCog\Storage\MemoryStorage;
use MiniCog\Storage\Storage;
use MiniCog\Storage\StorageFactory;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * MiniCog のエントリーポイント。
 *
 * PSR-15 のリクエストハンドラなので、サーバーとして動かす場合は handle() に PSR-7 リクエストを渡す
 * （任意の PSR-15 ランナーにもそのまま渡せる）。
 * サーバーを立てずに使う場合は httpHandler() を AWS SDK の http_handler に渡す:
 *
 *     $minicog = MiniCog::create(['userPoolId' => 'ap-northeast-1_example']);
 *     $client = new CognitoIdentityProviderClient([
 *         'region' => 'ap-northeast-1',
 *         'version' => 'latest',
 *         'credentials' => false,
 *         'http_handler' => $minicog->httpHandler(),
 *     ]);
 */
final class MiniCog implements RequestHandlerInterface
{
    public readonly UserPool $users;
    public readonly TokenService $tokens;
    public readonly CognitoService $cognito;
    public readonly SrpStatus $srp;
    private readonly App $app;

    /**
     * @param Storage $storage 状態の保存先（FileStorage / MemoryStorage / PdoStorage）
     * @param SrpStatus|null $srp 省略すると設定と GMP 拡張の有無から決める（テストで GMP の有無を固定するときに渡す）
     * @throws \RuntimeException srp.required なのに SRP を使えない場合
     */
    public function __construct(
        public readonly Config $config,
        public readonly Storage $storage = new MemoryStorage(),
        LoggerInterface $logger = new NullLogger(),
        ?SrpStatus $srp = null,
    ) {
        $this->srp = $srp ?? SrpStatus::fromConfig($config);
        $this->srp->assertBootable();
        $config->passwordAlgorithm();
        if ($problems = $config->productionProblems()) {
            throw new \RuntimeException("MINICOG_PROFILE=production requires:\n  - " . implode("\n  - ", $problems));
        }
        $srpServer = $this->srp->available() ? new SrpServer($config->userPoolId) : null;

        $this->users = new UserPool($this->storage, $config, $srpServer);
        $this->tokens = new TokenService($this->storage, $config, $this->users);
        $this->cognito = new CognitoService($config, $this->users, $this->tokens, $this->storage, $logger, $this->srp, $srpServer);
        $this->app = new App($config, $this->cognito, $this->users, $this->tokens, $this->storage, $logger, $this->srp);

        Seeder::apply($config->seed, $this->storage, $this->users);
    }

    /**
     * @param array $config Config::fromArray() の設定に加え、次の保存先を指定できる（省略時はメモリ上）
     *                      - storage: 保存先の DSN（StorageFactory。例: sqlite:/path/minicog.db）
     *                      - dataFile: JSON ファイル（storage: file:<パス> と同じ）
     */
    public static function create(array $config = [], ?LoggerInterface $logger = null): self
    {
        $storage = match (true) {
            isset($config['storage']) => StorageFactory::fromDsn($config['storage']),
            isset($config['dataFile']) => new FileStorage($config['dataFile']),
            default => new MemoryStorage(),
        };

        return new self(Config::fromArray($config), $storage, $logger ?? new NullLogger());
    }

    /**
     * PSR-15 の handle(ServerRequestInterface) より広い RequestInterface も受け付ける（引数の反変）。
     */
    public function handle(RequestInterface $request): ResponseInterface
    {
        return $this->app->handle($request);
    }

    /**
     * AWS SDK for PHP の http_handler として使える callable。
     *
     * @return callable(RequestInterface, array): PromiseInterface
     */
    public function httpHandler(): callable
    {
        return function (RequestInterface $request, array $options = []): PromiseInterface {
            $response = $this->handle($request);
            if ($response->getStatusCode() < 400) {
                return Create::promiseFor($response);
            }

            // SDK の GuzzleHandler と同じ形で reject すると、SDK がエラーボディを解析して
            // CognitoIdentityProviderException（getAwsErrorCode() が使える）を投げる
            return Create::rejectionFor([
                'exception' => new \RuntimeException(sprintf(
                    'Error executing "%s" on "%s"; HTTP %d',
                    $request->getMethod(),
                    $request->getUri(),
                    $response->getStatusCode(),
                )),
                'connection_error' => false,
                'response' => $response,
            ]);
        };
    }

    /**
     * 確認コードなどを経由せず、すぐにサインインできるユーザーを作る（テストのシード用）。
     *
     * @param array<string, string> $attributes
     */
    public function createConfirmedUser(string $username, string $password, array $attributes = []): array
    {
        if (isset($attributes['email']) && !isset($attributes['email_verified'])) {
            $attributes['email_verified'] = 'true';
        }

        return $this->users->create($username, $password, $attributes, UserPool::STATUS_CONFIRMED);
    }

    public function jwks(): array
    {
        return $this->tokens->jwks();
    }
}
