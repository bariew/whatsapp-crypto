<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Crypto;

/**
 * HMAC-SHA256 implementation
 */
class Hmac
{
    /**
     * {@inheritdoc}
     */
    public function sign(string $data, string $key): string
    {
        return hash_hmac('sha256', $data, $key, true);
    }

    /**
     * {@inheritdoc}
     */
    public function verify(string $data, string $key, string $signature): bool
    {
        // Calculate expected signature
        $expected = $this->sign($data, $key);

        // Use timing-safe comparison to prevent timing attacks
        return hash_equals($expected, $signature);
    }
}

