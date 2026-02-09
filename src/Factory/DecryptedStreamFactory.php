<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Factory;

use Psr\Http\Message\StreamInterface;
use bariew\WhatsAppCrypto\Crypto\MediaKeyBase64;
use bariew\WhatsAppCrypto\Enum\MediaType;
use bariew\WhatsAppCrypto\Stream\DecryptedStream;

/**
 * Factory for creating DecryptedStream instances
 */
class DecryptedStreamFactory
{
    /**
     * Create a DecryptedStream instance
     *
     * @param StreamInterface $stream The encrypted stream
     * @param string $mediaKey The mediaKey (32 bytes or Base64-encoded)
     * @param string $mediaType The media type (IMAGE, VIDEO, AUDIO, DOCUMENT)
     * @param bool $mediaKeyIsBase64 If true, mediaKey will be decoded from Base64
     * @return DecryptedStream
     * @throws \InvalidArgumentException If mediaKey is invalid or mediaType is not recognized
     */
    public function create(
        StreamInterface $stream,
        string $mediaKey,
        string $mediaType,
        bool $mediaKeyIsBase64 = false
    ): DecryptedStream {
        // Decode mediaKey if it's Base64-encoded
        if ($mediaKeyIsBase64) {
            $mediaKey = MediaKeyBase64::decode($mediaKey);
        }

        // Validate mediaKey length
        if (strlen($mediaKey) !== 32) {
            throw new \InvalidArgumentException(
                sprintf('mediaKey must be 32 bytes, got %d bytes', strlen($mediaKey))
            );
        }

        // Validate mediaType
        if (!MediaType::isValid($mediaType)) {
            throw new \InvalidArgumentException(
                sprintf('Invalid media type: %s', $mediaType)
            );
        }

        return new DecryptedStream($stream, $mediaKey, $mediaType);
    }

    /**
     * Create a DecryptedStream from a file path
     *
     * @param string $filePath Path to the encrypted file
     * @param string $mediaKey The mediaKey (32 bytes or Base64-encoded)
     * @param string $mediaType The media type
     * @param bool $mediaKeyIsBase64 If true, mediaKey will be decoded from Base64
     * @return DecryptedStream
     */
    public function createFromFile(
        string $filePath,
        string $mediaKey,
        string $mediaType,
        bool $mediaKeyIsBase64 = false
    ): DecryptedStream {
        // Open file stream
        $stream = fopen($filePath, 'rb');
        
        if ($stream === false) {
            throw new \RuntimeException(
                sprintf('Failed to open file: %s', $filePath)
            );
        }

        return $this->create(
            new \GuzzleHttp\Psr7\Stream($stream),
            $mediaKey,
            $mediaType,
            $mediaKeyIsBase64
        );
    }

    /**
     * Get the application info for a media type
     *
     * @param string $mediaType The media type
     * @return string The application info
     */
    public function getApplicationInfo(string $mediaType): string
    {
        return MediaType::getApplicationInfo($mediaType);
    }
}

