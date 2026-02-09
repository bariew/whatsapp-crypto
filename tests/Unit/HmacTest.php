<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Tests\Unit;

use PHPUnit\Framework\TestCase;
use bariew\WhatsAppCrypto\Crypto\Hmac;

/**
 * Unit tests for HMAC implementation
 */
class HmacTest extends TestCase
{
    private Hmac $hmac;

    protected function setUp(): void
    {
        $this->hmac = new Hmac();
    }

    public function testSignReturns32ByteHash(): void
    {
        $data = 'Hello, World!';
        $key = random_bytes(32);

        $signature = $this->hmac->sign($data, $key);

        $this->assertEquals(32, strlen($signature));
    }

    public function testVerifyReturnsTrueForValidSignature(): void
    {
        $data = 'Hello, World!';
        $key = random_bytes(32);

        $signature = $this->hmac->sign($data, $key);
        $result = $this->hmac->verify($data, $key, $signature);

        $this->assertTrue($result);
    }

    public function testVerifyReturnsFalseForInvalidSignature(): void
    {
        $data = 'Hello, World!';
        $key = random_bytes(32);
        $invalidSignature = random_bytes(32);

        $result = $this->hmac->verify($data, $key, $invalidSignature);

        $this->assertFalse($result);
    }

    public function testVerifyReturnsFalseForTamperedData(): void
    {
        $originalData = 'Hello, World!';
        $tamperedData = 'Hello, Universe!';
        $key = random_bytes(32);

        $signature = $this->hmac->sign($originalData, $key);
        $result = $this->hmac->verify($tamperedData, $key, $signature);

        $this->assertFalse($result);
    }

    public function testVerifyReturnsFalseForWrongKey(): void
    {
        $data = 'Hello, World!';
        $key1 = random_bytes(32);
        $key2 = random_bytes(32);

        $signature = $this->hmac->sign($data, $key1);
        $result = $this->hmac->verify($data, $key2, $signature);

        $this->assertFalse($result);
    }

    public function testSignIsDeterministic(): void
    {
        $data = 'Hello, World!';
        $key = random_bytes(32);

        $signature1 = $this->hmac->sign($data, $key);
        $signature2 = $this->hmac->sign($data, $key);

        $this->assertEquals($signature1, $signature2);
    }

    public function testDifferentDataProduceDifferentSignatures(): void
    {
        $data1 = 'Hello, World!';
        $data2 = 'Hello, Universe!';
        $key = random_bytes(32);

        $signature1 = $this->hmac->sign($data1, $key);
        $signature2 = $this->hmac->sign($data2, $key);

        $this->assertNotEquals($signature1, $signature2);
    }

    public function testDifferentKeysProduceDifferentSignatures(): void
    {
        $data = 'Hello, World!';
        $key1 = random_bytes(32);
        $key2 = random_bytes(32);

        $signature1 = $this->hmac->sign($data, $key1);
        $signature2 = $this->hmac->sign($data, $key2);

        $this->assertNotEquals($signature1, $signature2);
    }

    public function testSignWithEmptyData(): void
    {
        $data = '';
        $key = random_bytes(32);

        $signature = $this->hmac->sign($data, $key);

        $this->assertEquals(32, strlen($signature));
    }

    public function testSignWithEmptyKey(): void
    {
        $data = 'Hello, World!';
        $key = '';

        $signature = $this->hmac->sign($data, $key);

        $this->assertEquals(32, strlen($signature));
    }

    public function testSignWithBinaryData(): void
    {
        $data = random_bytes(100);
        $key = random_bytes(32);

        $signature = $this->hmac->sign($data, $key);

        $this->assertEquals(32, strlen($signature));
    }

    public function testSignWithBinaryKey(): void
    {
        $data = 'Hello, World!';
        $key = random_bytes(32);

        $signature = $this->hmac->sign($data, $key);

        $this->assertEquals(32, strlen($signature));
    }

    public function testVerifyWithTruncatedSignature(): void
    {
        $data = 'Hello, World!';
        $key = random_bytes(32);

        $fullSignature = $this->hmac->sign($data, $key);
        $truncatedSignature = substr($fullSignature, 0, 10);

        // Full signature should verify
        $this->assertTrue($this->hmac->verify($data, $key, $fullSignature));

        // Truncated signature should not verify
        $this->assertFalse($this->hmac->verify($data, $key, $truncatedSignature));
    }

    public function testLargeDataSigning(): void
    {
        $data = random_bytes(1024 * 100); // 100KB
        $key = random_bytes(32);

        $signature = $this->hmac->sign($data, $key);

        $this->assertEquals(32, strlen($signature));
        $this->assertTrue($this->hmac->verify($data, $key, $signature));
    }
}

