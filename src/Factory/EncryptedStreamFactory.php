<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Factory;

use Psr\Http\Message\StreamInterface;
use bariew\WhatsAppCrypto\Crypto\MediaKeyBase64;
use bariew\WhatsAppCrypto\Enum\MediaType;
use bariew\WhatsAppCrypto\Stream\EncryptedStream;

/**
 * Factory for creating EncryptedStream instances
 */
class EncryptedStreamFactory
{
    /**
     * Create an EncryptedStream instance
     *
     * @param StreamInterface $stream The underlying stream (should be writable)
     * @param string $mediaKey The mediaKey (32 bytes or Base64-encoded)
     * @param string $mediaType The media type (IMAGE, VIDEO, AUDIO, DOCUMENT)
     * @param bool $mediaKeyIsBase64 If true, mediaKey will be decoded from Base64
     * @return EncryptedStream
     * @throws \InvalidArgumentException If mediaKey is invalid or mediaType is not recognized
     */
    public function create(
        StreamInterface $stream,
        string $mediaKey,
        string $mediaType,
        bool $mediaKeyIsBase64 = false
    ): EncryptedStream {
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

        return new EncryptedStream($stream, $mediaKey, $mediaType);
    }

    /**
     * Create an EncryptedStream with a newly generated mediaKey
     *
     * @param StreamInterface $stream The underlying stream
     * @param string $mediaType The media type
     * @return EncryptedStream
     */
    public function createWithGeneratedKey(
        StreamInterface $stream,
        string $mediaType
    ): EncryptedStream {
        // Generate a random 32-byte mediaKey
        $mediaKey = random_bytes(32);

        return $this->create($stream, $mediaKey, $mediaType, false);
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

