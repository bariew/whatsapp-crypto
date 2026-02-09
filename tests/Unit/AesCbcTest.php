<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Tests\Unit;

use PHPUnit\Framework\TestCase;
use bariew\WhatsAppCrypto\Crypto\AesCbc;

/**
 * Unit tests for AES-CBC implementation
 */
class AesCbcTest extends TestCase
{

    protected function getAesCbc()
    {
        return new AesCbc();
    }

    public function provideKeyIvPairs(): array
    {
        return [
            'valid_32byte_key_16byte_iv' => [
                'key' => random_bytes(32),
                'iv' => random_bytes(16),
            ],
        ];
    }

    public function testEncryptReturnsCiphertext(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = 'Hello, World!';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);

        $this->assertNotEquals($plaintext, $ciphertext);
    }

    public function testDecryptReturnsOriginalPlaintext(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = 'Hello, World!';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);
        $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key, $iv));

        $this->assertEquals($plaintext, $decrypted);
    }

    public function testEncryptDecryptWithDifferentData(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = 'Lorem ipsum dolor sit amet, consectetur adipiscing elit.';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);
        $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key, $iv));

        $this->assertEquals($plaintext, $decrypted);
    }

    public function testEncryptDecryptWithBinaryData(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = random_bytes(100);

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);
        $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key, $iv));

        $this->assertEquals($plaintext, $decrypted);
    }

    public function testEncryptDecryptWithEmptyString(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = '';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);
        $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key, $iv));

        $this->assertEquals($plaintext, $decrypted);
    }

    public function testEncryptDecryptWithShortData(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = 'A';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);
        $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key, $iv));

        $this->assertEquals($plaintext, $decrypted);
    }

    public function testDifferentIvProducesDifferentCiphertext(): void
    {
        $key = random_bytes(32);
        $iv1 = random_bytes(16);
        $iv2 = random_bytes(16);
        $plaintext = 'Hello, World!';

        $ciphertext1 = $this->getAesCbc()->encrypt($plaintext, $key, $iv1);
        $ciphertext2 = $this->getAesCbc()->encrypt($plaintext, $key, $iv2);

        $this->assertNotEquals($ciphertext1, $ciphertext2);
    }

    public function testDifferentKeyProducesDifferentCiphertext(): void
    {
        $key1 = random_bytes(32);
        $key2 = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = 'Hello, World!';

        $ciphertext1 = $this->getAesCbc()->encrypt($plaintext, $key1, $iv);
        $ciphertext2 = $this->getAesCbc()->encrypt($plaintext, $key2, $iv);

        $this->assertNotEquals($ciphertext1, $ciphertext2);
    }

    public function testDecryptWithWrongKeyProducesGarbage(): void
    {
        $key1 = random_bytes(32);
        $key2 = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = 'Hello, World!';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key1, $iv);

        // Decrypt with wrong key - should either throw or produce wrong output
        try {
            $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key2, $iv));
            // If no exception, verify output is different from original
            $this->assertNotEquals($plaintext, $decrypted);
        } catch (\RuntimeException $e) {
            // Exception is also acceptable - padding validation failed
            $this->assertTrue(true);
        }
    }

    public function testDecryptWithWrongIvProducesGarbage(): void
    {
        $key = random_bytes(32);
        $iv1 = random_bytes(16);
        $iv2 = random_bytes(16);
        $plaintext = 'Hello, World!';

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv1);

        // Decrypt with wrong IV - should either throw or produce wrong output
        try {
            $decrypted = $this->getAesCbc()->pkcs7Unpad($this->getAesCbc()->decrypt($ciphertext, $key, $iv2));
            // If no exception, verify output is different from original
            $this->assertNotEquals($plaintext, $decrypted);
        } catch (\RuntimeException $e) {
            // Exception is also acceptable - padding validation failed
            $this->assertTrue(true);
        }
    }

    public function testCiphertextLengthIsMultipleOfBlockSize(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);

        // Test with various plaintext lengths
        $lengths = [1, 15, 16, 17, 31, 32, 33, 100, 1000];

        foreach ($lengths as $length) {
            $plaintext = str_repeat('A', $length);
            $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);

            $this->assertEquals(0, strlen($ciphertext) % 16, 
                "Ciphertext length for {$length}-byte plaintext should be multiple of 16");
        }
    }

    public function testEncryptDecryptLargeData(): void
    {
        $key = random_bytes(32);
        $iv = random_bytes(16);
        $plaintext = random_bytes(1024 * 100); // 100KB

        $ciphertext = $this->getAesCbc()->encrypt($plaintext, $key, $iv);
        $decrypted = $this->getAesCbc()->decrypt($ciphertext, $key, $iv);

        $this->assertEquals($plaintext, $decrypted);
    }
}

