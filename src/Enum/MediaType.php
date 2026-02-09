<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Enum;

/**
 * Media type constants for WhatsApp encryption
 */
class MediaType
{
    public const IMAGE = 'IMAGE';
    public const VIDEO = 'VIDEO';
    public const AUDIO = 'AUDIO';
    public const DOCUMENT = 'DOCUMENT';

    /**
     * Get the application info string for a media type
     *
     * @param string $mediaType One of the MediaType constants
     * @return string The application info for HKDF
     * @throws \InvalidArgumentException If media type is not recognized
     */
    public static function getApplicationInfo(string $mediaType): string
    {
        switch ($mediaType) {
            case self::IMAGE:
                return 'WhatsApp Image Keys';
            case self::VIDEO:
                return 'WhatsApp Video Keys';
            case self::AUDIO:
                return 'WhatsApp Audio Keys';
            case self::DOCUMENT:
                return 'WhatsApp Document Keys';
            default:
                throw new \InvalidArgumentException(
                    sprintf('Unknown media type: %s', $mediaType)
                );
        }
    }

    /**
     * Check if a media type is valid
     *
     * @param string $mediaType The media type to validate
     * @return bool True if valid, false otherwise
     */
    public static function isValid(string $mediaType): bool
    {
        return in_array($mediaType, [self::IMAGE, self::VIDEO, self::AUDIO, self::DOCUMENT], true);
    }
}

