<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Tests\Unit;

use PHPUnit\Framework\TestCase;
use bariew\WhatsAppCrypto\Crypto\Hkdf;

/**
 * Unit tests for HKDF implementation
 */
class HkdfTest extends TestCase
{
    private Hkdf $hkdf;

    protected function setUp(): void
    {
        $this->hkdf = new Hkdf();
    }

    public function testDeriveReturnsCorrectLength(): void
    {
        $key = random_bytes(32);
        $info = 'test info';
        $length = 32;

        $result = $this->hkdf->derive($key, $length, $info);

        $this->assertEquals($length, strlen($result));
    }

    public function testDeriveWithDifferentLengths(): void
    {
        $key = random_bytes(32);
        $info = 'test info';

        $lengths = [16, 32, 48, 64, 112];

        foreach ($lengths as $length) {
            $result = $this->hkdf->derive($key, $length, $info);
            $this->assertEquals($length, strlen($result));
        }
    }

    public function testDeriveWithEmptySalt(): void
    {
        $key = random_bytes(32);
        $info = 'test info';
        $length = 32;

        $result = $this->hkdf->derive($key, $length, $info, '');

        $this->assertEquals($length, strlen($result));
    }

    public function testDeriveWithSalt(): void
    {
        $key = random_bytes(32);
        $info = 'test info';
        $salt = random_bytes(16);
        $length = 32;

        $result = $this->hkdf->derive($key, $length, $info, $salt);

        $this->assertEquals($length, strlen($result));
    }

    public function testDeriveIsDeterministic(): void
    {
        $key = random_bytes(32);
        $info = 'test info';
        $salt = 'test salt';
        $length = 32;

        $result1 = $this->hkdf->derive($key, $length, $info, $salt);
        $result2 = $this->hkdf->derive($key, $length, $info, $salt);

        $this->assertEquals($result1, $result2);
    }

    public function testDeriveDifferentKeysProduceDifferentResults(): void
    {
        $info = 'test info';
        $salt = 'test salt';
        $length = 32;

        $key1 = random_bytes(32);
        $key2 = random_bytes(32);

        $result1 = $this->hkdf->derive($key1, $length, $info, $salt);
        $result2 = $this->hkdf->derive($key2, $length, $info, $salt);

        $this->assertNotEquals($result1, $result2);
    }

    public function testDeriveDifferentInfoProduceDifferentResults(): void
    {
        $key = random_bytes(32);
        $salt = 'test salt';
        $length = 32;

        $result1 = $this->hkdf->derive($key, $length, 'info 1', $salt);
        $result2 = $this->hkdf->derive($key, $length, 'info 2', $salt);

        $this->assertNotEquals($result1, $result2);
    }

    public function testExpandTo112Bytes(): void
    {
        $key = random_bytes(32);
        $info = 'WhatsApp Image Keys';

        $result = $this->hkdf->derive($key, 112, $info);

        $this->assertEquals(112, strlen($result));
    }
}

