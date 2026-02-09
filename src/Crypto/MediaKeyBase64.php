<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Crypto;

/**
 * Helper class for Base64 encoding/decoding of mediaKey
 */
class MediaKeyBase64
{
    /**
     * Decode a Base64-encoded mediaKey
     *
     * @param string $encodedKey The Base64-encoded mediaKey
     * @return string The decoded mediaKey (32 bytes)
     * @throws \InvalidArgumentException If the decoded key is not 32 bytes
     */
    public static function decode(string $encodedKey): string
    {
        $decoded = base64_decode($encodedKey, true);

        if ($decoded === false) {
            throw new \InvalidArgumentException('Invalid Base64-encoded mediaKey');
        }

        if (strlen($decoded) !== 32) {
            throw new \InvalidArgumentException(
                sprintf('mediaKey must be 32 bytes, got %d bytes', strlen($decoded))
            );
        }

        return $decoded;
    }

    /**
     * Encode a mediaKey to Base64
     *
     * @param string $key The mediaKey (32 bytes)
     * @return string The Base64-encoded mediaKey
     * @throws \InvalidArgumentException If the key is not 32 bytes
     */
    public static function encode(string $key): string
    {
        if (strlen($key) !== 32) {
            throw new \InvalidArgumentException(
                sprintf('mediaKey must be 32 bytes, got %d bytes', strlen($key))
            );
        }

        return base64_encode($key);
    }
}

