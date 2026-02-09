<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Stream;

use Psr\Http\Message\StreamInterface;

/**
 * PSR-7 stream decorator that encrypts data using WhatsApp encryption algorithm
 * 
 * Encryption process:
 * 1. Expand mediaKey to 112 bytes using HKDF-SHA256
 * 2. Split into iv, cipherKey, macKey
 * 3. Encrypt data with AES-CBC with PKCS7 padding
 * 4. Compute HMAC-SHA256 of (iv + encryptedData)
 * 5. Append first 10 bytes of HMAC as MAC
 */
class EncryptedStream extends AbstractStream
{
    /**
     * Encrypt and write data to the stream
     *
     * @param string $data The plaintext data to encrypt
     * @return int The number of bytes written (including MAC)
     * @throws \RuntimeException If encryption fails
     */
    public function write($data): int
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }
        return $this->stream->write($this->encrypt($data));
    }

    /**
     * Read the whole resource and write it encrypted
     *
     * @param StreamInterface $stream
     * @param int $length
     */
    public function readAndWrite(StreamInterface $stream, $length = 8192)
    {
        $content = '';
        while (!$stream->eof()) {
            $data = $this->encrypt($stream->read($length));
            $content .= $data;
            $this->stream->write($data);
        }
        $this->finish($content);
        $stream->close();
        $this->close();
    }

    /**
     * Encrypt a single chunk of data
     *
     * @param string $data The plaintext data
     * @return string The encrypted data with MAC appended
     */
    private function encrypt(string $data): string
    {
        // Encrypt with AES-CBC and PKCS7 padding
        return $this->aesCbc->encrypt($data, $this->cipherKey, $this->iv);
    }

    /**
     * Write signed mac in the end of the resource
     *
     * @param $encryptedData
     * @return int
     */
    public function finish($encryptedData)
    {
        $hmacData = $this->iv . $encryptedData;
        $computedMac = $this->hmac->sign($hmacData, $this->macKey);
        $computedMacTruncated = substr($computedMac, 0, self::MAC_LENGTH);

        return $this->stream->write($computedMacTruncated);
    }
}

