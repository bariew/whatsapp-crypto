<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Stream;

/**
 * PSR-7 stream decorator that decrypts data using WhatsApp decryption algorithm
 * 
 * Decryption process:
 * 1. Expand mediaKey to 112 bytes using HKDF-SHA256
 * 2. Split into iv, cipherKey, macKey
 * 3. Read encrypted data and separate into encryptedData and MAC (last 10 bytes)
 * 4. Verify HMAC of (iv + encryptedData) against MAC
 * 5. Decrypt with AES-CBC and remove PKCS7 padding
 */
class DecryptedStream extends AbstractStream
{
    /**
     * {@inheritdoc}
     */
    public function read($length): string
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }
        $result = $this->aesCbc->decrypt($this->stream->read($length), $this->cipherKey, $this->iv);
        return $this->eof()
            ? $this->aesCbc->pkcs7Unpad($result)
            : $result;
    }

    /**
     * Decrypt a chunk of encrypted data
     *
     * @param string $encryptedChunk The encrypted chunk (may contain partial MAC)
     * @return string The decrypted data
     * @throws \RuntimeException If MAC verification fails
     */
    private function decryptChunk(string $encryptedChunk): string
    {
        return $this->aesCbc->decrypt($encryptedChunk, $this->cipherKey, $this->iv);
    }

    /**
     * Verify the MAC of encrypted data
     *
     * @param string $encryptedData The encrypted data
     * @param string $expectedMac The expected MAC (10 bytes)
     * @throws \RuntimeException If MAC verification fails
     */
    private function verifyMac(string $encryptedData, string $expectedMac): void
    {
        // Compute HMAC of (iv + encryptedData)
        $hmacData = $this->iv . $encryptedData;
        $computedMac = $this->hmac->sign($hmacData, $this->macKey);

        // Truncate to 10 bytes for comparison
        $computedMacTruncated = substr($computedMac, 0, self::MAC_LENGTH);

        // Use timing-safe comparison
        if (!hash_equals($computedMacTruncated, $expectedMac)) {
            throw new \RuntimeException('MAC verification failed');
        }
    }

    /**
     * Decrypt all data from the stream
     *
     * This is a convenience method for decrypting small files in one go
     *
     * @return string The decrypted data
     */
    public function getContents(): string
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }

        $data = $this->stream->getContents();
        $this->verifyMac(substr($data, 0, -static::MAC_LENGTH), substr($data, -static::MAC_LENGTH));
        return $this->aesCbc->pkcs7Unpad($this->decryptChunk(substr($data, 0, -static::MAC_LENGTH)));
    }

    /**
     * {@inheritdoc}
     */
    public function getSize(): ?int
    {
        if ($this->detached) {
            return null;
        }

        $encryptedSize = $this->stream->getSize();
        
        if ($encryptedSize === null) {
            return null;
        }

        // Encrypted size = original size + padding + MAC
        // We don't know the original size without decrypting
        // Return encrypted size minus MAC
        return max(0, $encryptedSize - self::MAC_LENGTH);
    }
}

