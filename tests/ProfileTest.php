<?php

namespace MiniCog\Tests;

use MiniCog\Config;
use MiniCog\MiniCog;

/**
 * MINICOG_PROFILE=production（堅牢な既定値と、必須の設定）。
 */
final class ProfileTest extends TestCase
{
    public function testLocalIsDefault(): void
    {
        $config = Config::fromArray([]);

        $this->assertSame('local', $config->profile);
        $this->assertTrue($config->logCodes);
        $this->assertNull($config->corsOrigins);
        $this->assertNull($config->ipMaxFailures);
        $this->assertSame([], $config->productionProblems());
    }

    public function testProductionRequiresSettings(): void
    {
        try {
            MiniCog::create(['profile' => 'production', 'fixedCode' => '123456']);
            $this->fail('expected failure');
        } catch (\RuntimeException $e) {
            foreach (['baseUrl', 'clients', 'adminCredentials', 'signingKeys', 'fixedCode'] as $name) {
                $this->assertStringContainsString($name, $e->getMessage());
            }
        }
    }

    public function testProductionDefaults(): void
    {
        $config = Config::fromArray($this->production());

        $this->assertSame([], $config->productionProblems());
        $this->assertFalse($config->logCodes);
        $this->assertSame(['https://app.example.com', 'http://localhost:3000'], $config->corsOrigins);
        $this->assertSame(['algorithm' => 'argon2id'], $config->passwordHashing);
        $this->assertTrue($config->signInLockout);
        $this->assertSame(100, $config->ipMaxFailures);

        $minicog = new MiniCog($config);
        $this->assertSame('production', $minicog->config->profile);
    }

    public function testExplicitSettingsWin(): void
    {
        $config = Config::fromArray($this->production() + [
            'logCodes' => true,
            'corsOrigins' => ['https://other.example'],
            'ipMaxFailures' => null,
            'passwordHashing' => ['algorithm' => 'bcrypt', 'cost' => 12],
        ]);

        $this->assertTrue($config->logCodes);
        $this->assertSame(['https://other.example'], $config->corsOrigins);
        $this->assertNull($config->ipMaxFailures);
        $this->assertSame(['algorithm' => 'bcrypt', 'cost' => 12], $config->passwordHashing);
    }

    public function testProductionWarnings(): void
    {
        $warnings = Config::fromArray($this->production())->productionWarnings();
        $this->assertCount(2, $warnings);
        $this->assertStringContainsString('admin UI', $warnings[0]);
        $this->assertStringContainsString('trustedProxies', $warnings[1]);

        $config = Config::fromArray($this->production() + ['adminUi' => ['group' => 'ops'], 'trustedProxies' => ['10.0.0.0/8']]);
        $this->assertSame([], $config->productionWarnings());
        $this->assertSame([], Config::fromArray($this->production() + ['adminUi' => ['enabled' => false], 'trustedProxies' => ['10.0.0.0/8']])->productionWarnings());
    }

    public function testUnknownProfile(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Config::fromArray(['profile' => 'staging']);
    }

    public function testConfigFromEnv(): void
    {
        putenv('MINICOG_PROFILE=production');
        try {
            $config = Config::fromEnv();
            $this->assertSame('production', $config->profile);
            $this->assertNotSame([], $config->productionProblems());
        } finally {
            putenv('MINICOG_PROFILE');
        }
    }

    private function production(): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $pem);

        return [
            'profile' => 'production',
            'baseUrl' => 'https://idp.example.com',
            'clients' => [
                ['clientId' => 'web', 'callbackUrls' => ['https://app.example.com/callback', 'http://localhost:3000/cb']],
                ['clientId' => 'spa', 'callbackUrls' => ['https://app.example.com/other']],
            ],
            'adminCredentials' => [['accessKeyId' => 'AKIA', 'secretAccessKey' => 'secret']],
            'signingKeys' => [['pem' => $pem]],
        ];
    }
}
