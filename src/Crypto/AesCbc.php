<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Crypto;

/**
 * AES-CBC encryption/decryption implementation using OpenSSL
 */
class AesCbc
{
    protected $iv;
    /**
     * Block size for AES (128 bits = 16 bytes)
     */
    private const BLOCK_SIZE = 16;

    /**
     * {@inheritdoc}
     */
    public function encrypt(string $data, string $key, string $iv): string
    {
        $this->iv = $this->iv ?: $iv;
        $result = '';
        $len = strlen($data);
        for ($i = 0; $i < $len; $i += static::BLOCK_SIZE) {
            $chunk = substr($data, $i, static::BLOCK_SIZE);
            if (strlen($chunk) < static::BLOCK_SIZE) {
                $chunk = $this->pkcs7Pad($chunk, static::BLOCK_SIZE);
            }

            $chunk = openssl_encrypt(
                $chunk,
                'aes-256-cbc',
                $key,
                OPENSSL_RAW_DATA | OPENSSL_NO_PADDING,
                $this->iv
            );
            $result .= $chunk;
            $this->iv = $chunk;
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    function decrypt(string $data, string $key, string $iv): string
    {
        $this->iv = $this->iv ?: $iv;
        $result = '';
        $len = strlen($data);
        for ($i = 0; $i < $len; $i += static::BLOCK_SIZE) {
            $chunk = substr($data, $i, static::BLOCK_SIZE);
            if (strlen($chunk) < static::BLOCK_SIZE) {
                continue;
//                return $this->pkcs7Unpad($result.$chunk);
            }
            $result .= openssl_decrypt(
                $chunk,
                'aes-256-cbc',
                $key,
                OPENSSL_RAW_DATA | OPENSSL_NO_PADDING,
                $this->iv
            );
            $this->iv = $chunk;
        }
        return $result;
    }

    /**
     * Apply PKCS7 padding to data
     *
     * @param string $data The data to pad
     * @param int $blockSize The block size in bytes
     * @return string The padded data
     */
    public function pkcs7Pad(string $data, int $blockSize): string
    {
        $padLength = $blockSize - (strlen($data) % $blockSize);
        return $data . str_repeat(chr($padLength), $padLength);
    }

    /**
     * Remove PKCS7 padding from data
     *
     * @param string $data The padded data
     * @return string The unpadded data
     */
    public function pkcs7Unpad(string $data): string
    {
        $length = strlen($data);
        
        if ($length === 0) {
            return (string) $data;
        }

        $padLength = ord($data[$length - 1]);

        return (string) substr($data, 0, $length - $padLength);
    }
}

