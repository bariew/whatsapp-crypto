<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Crypto;

/**
 * HKDF implementation using SHA-256
 * 
 * @see https://tools.ietf.org/html/rfc5869
 */
class Hkdf
{
    /**
     * HKDF-SHA256 совместимый с Signal/WhatsApp
     *
     * @param string $ikm  Исходный ключ (Input Key Material) - бинарный
     * @param int    $length Желаемая длина выводимого ключа
     * @param string $info Информация для контекста - бинарная
     * @param string $salt Соль (binary) - обязательно, если протокол требует
     * @return string Выводимый ключ (binary)
     * @throws \InvalidArgumentException если длина слишком большая
     */
    function derive(string $ikm, int $length, string $info, $salt = ""): string
    {
        $hashLen = 32; // SHA256 output length

        if ($length > 255 * $hashLen) {
            throw new \InvalidArgumentException('Length too long for HKDF-SHA256');
        }

        // Extract
        $prk = hash_hmac('sha256', $ikm, $salt, true);

        // Expand
        $okm = '';
        $t = '';
        $counter = 1;

        while (strlen($okm) < $length) {
            $t = hash_hmac('sha256', $t . $info . chr($counter), $prk, true);
            $okm .= $t;
            $counter++;
        }

        return substr($okm, 0, $length);
    }

}

