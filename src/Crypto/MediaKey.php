<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Crypto;

/**
 * Class for handling WhatsApp mediaKey expansion and key derivation
 */
class MediaKey
{
    /**
     * Length of expanded mediaKey in bytes
     */
    public const EXPANDED_LENGTH = 112;

    /**
     * Length of cipher key in bytes
     */
    public const CIPHER_KEY_LENGTH = 32;

    /**
     * Length of IV in bytes
     */
    public const IV_LENGTH = 16;

    /**
     * Length of MAC key in bytes
     */
    public const MAC_KEY_LENGTH = 32;

    /**
     * Length of reference key in bytes
     */
    public const REF_KEY_LENGTH = 32;

    /**
     * @var Hkdf HKDF implementation
     */
    private Hkdf $hkdf;

    /**
     * Constructor
     *
     * @param Hkdf|null $hkdf HKDF implementation (optional, uses default if null)
     */
    public function __construct(?Hkdf $hkdf = null)
    {
        $this->hkdf = $hkdf ?? new Hkdf();
    }

    /**
     * Expand a mediaKey to 112 bytes using HKDF-SHA256
     *
     * @param string $mediaKey The mediaKey (32 bytes)
     * @param string $applicationInfo Application-specific info (e.g., "WhatsApp Image Keys")
     * @return string The expanded mediaKey (112 bytes)
     */
    public function expand(string $mediaKey, string $applicationInfo): string
    {
        return $this->hkdf->derive($mediaKey, self::EXPANDED_LENGTH, $applicationInfo);
    }

    /**
     * Extract IV from expanded mediaKey
     *
     * @param string $mediaKeyExpanded The expanded mediaKey (112 bytes)
     * @return string The IV (16 bytes)
     */
    public function getIv(string $mediaKeyExpanded): string
    {
        return substr($mediaKeyExpanded, 0, self::IV_LENGTH);
    }

    /**
     * Extract cipher key from expanded mediaKey
     *
     * @param string $mediaKeyExpanded The expanded mediaKey (112 bytes)
     * @return string The cipher key (32 bytes)
     */
    public function getCipherKey(string $mediaKeyExpanded): string
    {
        return substr($mediaKeyExpanded, self::IV_LENGTH, self::CIPHER_KEY_LENGTH);
    }

    /**
     * Extract MAC key from expanded mediaKey
     *
     * @param string $mediaKeyExpanded The expanded mediaKey (112 bytes)
     * @return string The MAC key (32 bytes)
     */
    public function getMacKey(string $mediaKeyExpanded): string
    {
        return substr($mediaKeyExpanded, self::IV_LENGTH + self::CIPHER_KEY_LENGTH, self::MAC_KEY_LENGTH);
    }

    /**
     * Extract reference key from expanded mediaKey
     *
     * @param string $mediaKeyExpanded The expanded mediaKey (112 bytes)
     * @return string The reference key (32 bytes, not used in current implementation)
     */
    public function getRefKey(string $mediaKeyExpanded): string
    {
        return substr($mediaKeyExpanded, self::IV_LENGTH + self::CIPHER_KEY_LENGTH + self::MAC_KEY_LENGTH);
    }

    /**
     * Expand mediaKey and return all derived keys
     *
     * @param string $mediaKey The mediaKey (32 bytes)
     * @param string $applicationInfo Application-specific info
     * @return array Associative array with 'iv', 'cipherKey', 'macKey', 'refKey'
     */
    public function expandAll(string $mediaKey, string $applicationInfo): array
    {
        $expanded = $this->expand($mediaKey, $applicationInfo);

        return [
            'iv' => $this->getIv($expanded),
            'cipherKey' => $this->getCipherKey($expanded),
            'macKey' => $this->getMacKey($expanded),
            'refKey' => $this->getRefKey($expanded),
        ];
    }
}

