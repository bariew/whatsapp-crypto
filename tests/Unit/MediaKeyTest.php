<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Tests\Unit;

use PHPUnit\Framework\TestCase;
use bariew\WhatsAppCrypto\Crypto\MediaKey;
use bariew\WhatsAppCrypto\Enum\MediaType;

/**
 * Unit tests for MediaKey class
 */
class MediaKeyTest extends TestCase
{
    private MediaKey $mediaKey;

    protected function setUp(): void
    {
        $this->mediaKey = new MediaKey();
    }

    public function testExpandReturns112Bytes(): void
    {
        $mediaKey = random_bytes(32);
        $applicationInfo = 'WhatsApp Image Keys';

        $expanded = $this->mediaKey->expand($mediaKey, $applicationInfo);

        $this->assertEquals(112, strlen($expanded));
    }

    public function testExpandIsDeterministic(): void
    {
        $mediaKey = random_bytes(32);
        $applicationInfo = 'WhatsApp Image Keys';

        $expanded1 = $this->mediaKey->expand($mediaKey, $applicationInfo);
        $expanded2 = $this->mediaKey->expand($mediaKey, $applicationInfo);

        $this->assertEquals($expanded1, $expanded2);
    }

    public function testExpandAllReturnsAllKeys(): void
    {
        $mediaKey = random_bytes(32);
        $applicationInfo = 'WhatsApp Image Keys';

        $keys = $this->mediaKey->expandAll($mediaKey, $applicationInfo);

        $this->assertArrayHasKey('iv', $keys);
        $this->assertArrayHasKey('cipherKey', $keys);
        $this->assertArrayHasKey('macKey', $keys);
        $this->assertArrayHasKey('refKey', $keys);

        $this->assertEquals(16, strlen($keys['iv']));
        $this->assertEquals(32, strlen($keys['cipherKey']));
        $this->assertEquals(32, strlen($keys['macKey']));
        $this->assertEquals(32, strlen($keys['refKey']));
    }

    public function testGetIvReturns16Bytes(): void
    {
        $mediaKey = random_bytes(32);
        $expanded = $this->mediaKey->expand($mediaKey, 'WhatsApp Image Keys');

        $iv = $this->mediaKey->getIv($expanded);

        $this->assertEquals(16, strlen($iv));
        $this->assertEquals(substr($expanded, 0, 16), $iv);
    }

    public function testGetCipherKeyReturns32Bytes(): void
    {
        $mediaKey = random_bytes(32);
        $expanded = $this->mediaKey->expand($mediaKey, 'WhatsApp Image Keys');

        $cipherKey = $this->mediaKey->getCipherKey($expanded);

        $this->assertEquals(32, strlen($cipherKey));
        $this->assertEquals(substr($expanded, 16, 32), $cipherKey);
    }

    public function testGetMacKeyReturns32Bytes(): void
    {
        $mediaKey = random_bytes(32);
        $expanded = $this->mediaKey->expand($mediaKey, 'WhatsApp Image Keys');

        $macKey = $this->mediaKey->getMacKey($expanded);

        $this->assertEquals(32, strlen($macKey));
        $this->assertEquals(substr($expanded, 48, 32), $macKey);
    }

    public function testGetRefKeyReturns32Bytes(): void
    {
        $mediaKey = random_bytes(32);
        $expanded = $this->mediaKey->expand($mediaKey, 'WhatsApp Image Keys');

        $refKey = $this->mediaKey->getRefKey($expanded);

        $this->assertEquals(32, strlen($refKey));
        $this->assertEquals(substr($expanded, 80), $refKey);
    }

    public function testDifferentMediaTypesProduceDifferentKeys(): void
    {
        $mediaKey = random_bytes(32);

        $keysImage = $this->mediaKey->expandAll($mediaKey, MediaType::getApplicationInfo(MediaType::IMAGE));
        $keysVideo = $this->mediaKey->expandAll($mediaKey, MediaType::getApplicationInfo(MediaType::VIDEO));
        $keysAudio = $this->mediaKey->expandAll($mediaKey, MediaType::getApplicationInfo(MediaType::AUDIO));
        $keysDoc = $this->mediaKey->expandAll($mediaKey, MediaType::getApplicationInfo(MediaType::DOCUMENT));

        $this->assertNotEquals($keysImage['cipherKey'], $keysVideo['cipherKey']);
        $this->assertNotEquals($keysVideo['cipherKey'], $keysAudio['cipherKey']);
        $this->assertNotEquals($keysAudio['cipherKey'], $keysDoc['cipherKey']);
    }

    public function testExpandWithDifferentApplicationInfoProducesDifferentKeys(): void
    {
        $mediaKey = random_bytes(32);

        $keys1 = $this->mediaKey->expandAll($mediaKey, 'App Info 1');
        $keys2 = $this->mediaKey->expandAll($mediaKey, 'App Info 2');

        $this->assertNotEquals($keys1['cipherKey'], $keys2['cipherKey']);
    }

    public function testExpandWithDifferentMediaKeyProducesDifferentKeys(): void
    {
        $key1 = random_bytes(32);
        $key2 = random_bytes(32);
        $applicationInfo = 'WhatsApp Image Keys';

        $keys1 = $this->mediaKey->expandAll($key1, $applicationInfo);
        $keys2 = $this->mediaKey->expandAll($key2, $applicationInfo);

        $this->assertNotEquals($keys1['cipherKey'], $keys2['cipherKey']);
    }

    public function testConstantsAreCorrect(): void
    {
        $this->assertEquals(112, MediaKey::EXPANDED_LENGTH);
        $this->assertEquals(32, MediaKey::CIPHER_KEY_LENGTH);
        $this->assertEquals(16, MediaKey::IV_LENGTH);
        $this->assertEquals(32, MediaKey::MAC_KEY_LENGTH);
        $this->assertEquals(32, MediaKey::REF_KEY_LENGTH);
    }
}

