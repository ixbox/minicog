<?php

namespace MiniCog\Tests;

use MiniCog\Storage\FileStorage;
use MiniCog\Storage\MemoryStorage;
use MiniCog\Storage\PdoStorage;
use MiniCog\Storage\Storage;
use MiniCog\Storage\StorageCopier;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Storage の実装が満たすべき振る舞い。実装を足したら storages() に加える。
 *
 * PostgreSQL は MINICOG_TEST_PGSQL_DSN を指定したときだけ対象にする（テストのたびに中身を消す）。
 *   MINICOG_TEST_PGSQL_DSN='pgsql:host=127.0.0.1;port=5432;dbname=minicog;user=minicog;password=minicog'
 */
final class StorageContractTest extends \PHPUnit\Framework\TestCase
{
    /** @var list<string> */
    private static array $files = [];

    /**
     * @return array<string, array{callable(): Storage}>
     */
    public static function storages(): array
    {
        $storages = [
            'MemoryStorage' => [fn () => new MemoryStorage()],
            'FileStorage' => [function () {
                $file = tempnam(sys_get_temp_dir(), 'minicog-storage-');
                self::$files[] = $file;

                return new FileStorage($file);
            }],
            'PdoStorage(SQLite memory)' => [fn () => PdoStorage::connect('sqlite::memory:')],
            'PdoStorage(SQLite file)' => [function () {
                $file = tempnam(sys_get_temp_dir(), 'minicog-sqlite-');
                self::$files[] = $file;
                self::$files[] = "$file-wal";
                self::$files[] = "$file-shm";

                return PdoStorage::connect("sqlite:$file");
            }],
        ];
        $pgsql = getenv('MINICOG_TEST_PGSQL_DSN');
        if ($pgsql !== false && $pgsql !== '') {
            $storages['PdoStorage(PostgreSQL)'] = [function () use ($pgsql) {
                $storage = PdoStorage::connect($pgsql);
                $storage->clear(keys: true);

                return $storage;
            }];
        }

        return $storages;
    }

    public static function tearDownAfterClass(): void
    {
        foreach (self::$files as $file) {
            @unlink($file);
        }
    }

    // ------------------------------------------------------------------
    // ユーザー
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testUsers(callable $make): void
    {
        $users = $make()->users();

        $this->assertNull($users->findByUsername('alice'));
        $this->assertSame(0, $users->count());

        $alice = self::user('Alice', 'sub-a', 2, ['email' => 'Alice@Example.com']);
        $bob = self::user('bob', 'sub-b', 1, ['phone_number' => '+81900000000']);
        $users->save($alice);
        $users->save($bob);

        $this->assertSame($alice, $users->findByUsername('alice'));
        $this->assertSame($alice, $users->findByUsername('ALICE'));
        $this->assertSame($alice, $users->findByAttribute('email', 'alice@example.com'));
        $this->assertNull($users->findByAttribute('email', 'bob@example.com'));
        $this->assertSame($bob, $users->findBySub('sub-b'));
        $this->assertNull($users->findBySub('sub-x'));
        $this->assertSame(['bob', 'Alice'], array_column($users->all(), 'username'));
        $this->assertSame(2, $users->count());

        $alice['status'] = 'FORCE_CHANGE_PASSWORD';
        $users->save($alice);
        $this->assertSame('FORCE_CHANGE_PASSWORD', $users->findByUsername('alice')['status']);
        $this->assertSame(2, $users->count());

        $users->delete('ALICE');
        $this->assertNull($users->findByUsername('alice'));
        $this->assertSame(1, $users->count());
    }

    // ------------------------------------------------------------------
    // グループ
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testGroups(callable $make): void
    {
        $groups = $make()->groups();

        $groups->save(self::group('writers'));
        $groups->save(self::group('admins'));
        $this->assertSame(['admins', 'writers'], array_column($groups->all(), 'name'));
        $this->assertSame(2, $groups->count());
        $this->assertSame([], $groups->find('admins')['members']);

        $groups->addMember('admins', 'alice');
        $groups->addMember('admins', 'alice');
        $groups->addMember('admins', 'bob');
        $groups->addMember('writers', 'alice');
        $groups->addMember('missing', 'alice');
        $this->assertSame(['alice', 'bob'], $groups->find('admins')['members']);
        $this->assertNull($groups->find('missing'));

        $of = array_column($groups->groupsOf('alice'), 'name');
        sort($of);
        $this->assertSame(['admins', 'writers'], $of);

        // save は所属を保つ
        $groups->save(['description' => 'updated'] + self::group('admins'));
        $this->assertSame('updated', $groups->find('admins')['description']);
        $this->assertSame(['alice', 'bob'], $groups->find('admins')['members']);

        $groups->removeMember('admins', 'bob');
        $this->assertSame(['alice'], $groups->find('admins')['members']);

        $groups->removeUser('alice');
        $this->assertSame([], $groups->groupsOf('alice'));

        $groups->delete('writers');
        $this->assertNull($groups->find('writers'));
        $this->assertSame(1, $groups->count());
    }

    // ------------------------------------------------------------------
    // セッション
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testSessions(callable $make): void
    {
        $sessions = $make()->sessions();
        $now = time();

        $sessions->create('jti-1', self::session('alice', 'hash-1', $now + 100));
        $sessions->create('jti-2', self::session('alice', 'hash-2', $now - 1));
        $sessions->create('jti-3', self::session('bob', 'hash-3', $now + 100));

        $this->assertSame('hash-1', $sessions->find('jti-1')['refreshTokenHash']);
        $this->assertNotNull($sessions->find('jti-2'), '期限切れでも find は返す');
        $this->assertSame(['jti-3', self::session('bob', 'hash-3', $now + 100)], $sessions->findByRefreshTokenHash('hash-3'));
        $this->assertNull($sessions->findByRefreshTokenHash('hash-x'));

        $this->assertSame(2, $sessions->countActive());
        $this->assertSame(1, $sessions->countActive('alice'));

        $sessions->delete('jti-3');
        $this->assertNull($sessions->find('jti-3'));

        $sessions->deleteForUser('alice');
        $this->assertNull($sessions->find('jti-1'));
        $this->assertNull($sessions->find('jti-2'));
        $this->assertSame(0, $sessions->countActive());
    }

    // ------------------------------------------------------------------
    // 一時データ
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testEphemeral(callable $make): void
    {
        $storage = $make();
        $codes = $storage->authCodes();

        $codes->put('code-1', ['username' => 'alice'], 60);
        $entry = $codes->get('code-1');
        $this->assertSame('alice', $entry['username']);
        $this->assertGreaterThanOrEqual(time() + 59, $entry['expiresAt']);

        // 種類ごとに分かれている
        $this->assertNull($storage->challenges()->get('code-1'));
        $this->assertNull($storage->webSessions()->get('code-1'));
        $this->assertNull($storage->throttles()->get('code-1'));

        $this->assertSame('alice', $codes->take('code-1')['username']);
        $this->assertNull($codes->take('code-1'));
        $this->assertNull($codes->get('code-1'));

        $codes->put('expired', ['username' => 'bob'], -1);
        $this->assertNull($codes->get('expired'));
        $this->assertNull($codes->take('expired'));

        $storage->webSessions()->put('session-1', ['username' => 'alice'], 60);
        $storage->webSessions()->delete('session-1');
        $this->assertNull($storage->webSessions()->get('session-1'));
    }

    // ------------------------------------------------------------------
    // 署名鍵
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testKeys(callable $make): void
    {
        $keys = $make()->keys();

        $this->assertNull($keys->get());
        $key = ['kid' => 'kid-1', 'privateKey' => 'private', 'publicKey' => 'public'];
        $keys->save($key);
        $this->assertSame($key, $keys->get());
        $keys->delete();
        $this->assertNull($keys->get());
    }

    // ------------------------------------------------------------------
    // トランザクションと初期化
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testTransactionCommitsAtOnce(callable $make): void
    {
        $storage = $make();

        $result = $storage->transaction(function () use ($storage) {
            $storage->users()->save(self::user('alice', 'sub-a', 1));
            // 同じトランザクションの中では書いた値が見える
            $this->assertNotNull($storage->users()->findByUsername('alice'));

            return $storage->transaction(function () use ($storage) {
                $storage->groups()->save(self::group('admins'));

                return 'done';
            });
        });

        $this->assertSame('done', $result);
        $this->assertNotNull($storage->users()->findByUsername('alice'));
        $this->assertNotNull($storage->groups()->find('admins'));
    }

    #[DataProvider('storages')]
    public function testTransactionRollsBackOnException(callable $make): void
    {
        $storage = $make();
        $storage->users()->save(self::user('alice', 'sub-a', 1));

        try {
            $storage->transaction(function () use ($storage) {
                $storage->users()->delete('alice');
                $storage->users()->save(self::user('bob', 'sub-b', 2));
                throw new \RuntimeException('abort');
            });
            $this->fail('exception expected');
        } catch (\RuntimeException $e) {
            $this->assertSame('abort', $e->getMessage());
        }

        $this->assertNotNull($storage->users()->findByUsername('alice'));
        $this->assertNull($storage->users()->findByUsername('bob'));

        // ロールバック後も普通に書ける
        $storage->users()->save(self::user('carol', 'sub-c', 3));
        $this->assertNotNull($storage->users()->findByUsername('carol'));
    }

    #[DataProvider('storages')]
    public function testClear(callable $make): void
    {
        $storage = $make();
        $storage->users()->save(self::user('alice', 'sub-a', 1));
        $storage->groups()->save(self::group('admins'));
        $storage->sessions()->create('jti-1', self::session('alice', 'hash-1', time() + 100));
        $storage->challenges()->put('challenge-1', ['name' => 'X'], 60);
        $storage->throttles()->put('user:alice', ['count' => 1], 60);
        $storage->keys()->save(['kid' => 'kid-1', 'privateKey' => 'p', 'publicKey' => 'q']);

        $storage->clear();
        $this->assertSame(0, $storage->users()->count());
        $this->assertSame(0, $storage->groups()->count());
        $this->assertNull($storage->sessions()->find('jti-1'));
        $this->assertNull($storage->challenges()->get('challenge-1'));
        $this->assertNull($storage->throttles()->get('user:alice'));
        $this->assertNotNull($storage->keys()->get(), '署名鍵は残す');

        $storage->clear(keys: true);
        $this->assertNull($storage->keys()->get());
    }

    // ------------------------------------------------------------------
    // 写し替え（StorageCopier）
    // ------------------------------------------------------------------

    #[DataProvider('storages')]
    public function testCopyFromMemoryStorage(callable $make): void
    {
        $from = new MemoryStorage();
        $from->users()->save(self::user('alice', 'sub-a', 1, ['email' => 'alice@example.com']));
        $from->users()->save(self::user('bob', 'sub-b', 2));
        $from->groups()->save(self::group('admins'));
        $from->groups()->addMember('admins', 'bob');
        $from->groups()->addMember('admins', 'alice');
        $from->keys()->save(['kid' => 'kid-1', 'privateKey' => 'p', 'publicKey' => 'q']);
        $from->sessions()->create('jti-1', self::session('alice', 'hash-1', time() + 100));

        $to = $make();
        $this->assertSame(['users' => 2, 'groups' => 1, 'key' => true], StorageCopier::copy($from, $to));

        $this->assertSame($from->users()->all(), $to->users()->all());
        $this->assertSame('alice', $to->users()->findByAttribute('email', 'ALICE@example.com')['username']);
        $this->assertSame(['bob', 'alice'], $to->groups()->find('admins')['members']);
        $this->assertSame('kid-1', $to->keys()->get()['kid']);
        $this->assertNull($to->sessions()->find('jti-1'), 'セッションは写さない');

        $this->expectException(\RuntimeException::class);
        StorageCopier::copy($from, $to);
    }

    // ------------------------------------------------------------------
    // FileStorage / MemoryStorage 固有: 既存のデータファイルの形式をそのまま読める
    // ------------------------------------------------------------------

    public function testMemoryStorageReadsExistingDataFormat(): void
    {
        $storage = new MemoryStorage([
            'users' => ['alice' => self::user('alice', 'sub-a', 1)],
            'groups' => ['admins' => self::group('admins') + ['members' => ['alice']]],
            'sessions' => ['jti-1' => self::session('alice', 'hash-1', time() + 100)],
            'webSessions' => ['cookie-1' => ['username' => 'alice', 'expiresAt' => time() + 100]],
            'signingKey' => ['kid' => 'kid-1', 'privateKey' => 'p', 'publicKey' => 'q'],
        ]);

        $this->assertSame('sub-a', $storage->users()->findByUsername('alice')['attributes']['sub']);
        $this->assertSame(['admins'], array_column($storage->groups()->groupsOf('alice'), 'name'));
        $this->assertSame('jti-1', $storage->sessions()->findByRefreshTokenHash('hash-1')[0]);
        $this->assertSame('alice', $storage->webSessions()->get('cookie-1')['username']);
        $this->assertSame('kid-1', $storage->keys()->get()['kid']);
    }

    // ------------------------------------------------------------------
    // 補助
    // ------------------------------------------------------------------

    private static function user(string $username, string $sub, int $createdAt, array $attributes = []): array
    {
        return [
            'username' => $username,
            'passwordHash' => null,
            'attributes' => ['sub' => $sub] + $attributes,
            'status' => 'CONFIRMED',
            'enabled' => true,
            'createdAt' => $createdAt,
            'updatedAt' => $createdAt,
            'codes' => [],
        ];
    }

    private static function group(string $name): array
    {
        return [
            'name' => $name,
            'description' => null,
            'precedence' => null,
            'roleArn' => null,
            'createdAt' => 1,
            'updatedAt' => 1,
        ];
    }

    private static function session(string $username, string $hash, int $expiresAt): array
    {
        return [
            'refreshTokenHash' => $hash,
            'username' => $username,
            'clientId' => 'client',
            'scopes' => ['openid'],
            'authTime' => 1,
            'expiresAt' => $expiresAt,
        ];
    }
}
