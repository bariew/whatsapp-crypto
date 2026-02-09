<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Tests\Integration;

use bariew\WhatsAppCrypto\Factory\EncryptedStreamFactory;
use bariew\WhatsAppCrypto\Sidecar\SidecarGenerator;
use GuzzleHttp\Psr7\Stream;
use PHPUnit\Framework\TestCase;
use bariew\WhatsAppCrypto\Factory\DecryptedStreamFactory;
use bariew\WhatsAppCrypto\Stream\DecryptedStream;
use bariew\WhatsAppCrypto\Stream\EncryptedStream;

/**
 * Integration tests using sample files
 */
class EncryptionIntegrationTest extends TestCase
{
    private string $samplesDir;

    protected function setUp(): void
    {
        $this->samplesDir = __DIR__ . '/../../samples';
    }

    /**
     * Test using DecryptedStream class for AUDIO
     */
    public function testDecryptedStreamAudio(): void
    {
        $this->_testDecryptedStream('AUDIO');
    }

    /**
     * Test using DecryptedStream class for IMAGE
     */
    public function testDecryptedStreamImage(): void
    {
        $this->_testDecryptedStream('IMAGE');
    }

    /**
     * Test using DecryptedStream class for VIDEO
     */
    public function testDecryptedStreamVideo(): void
    {
        $this->_testDecryptedStream('VIDEO');
    }

    /**
     * Test using DecryptedStream class for AUDIO
     */
    public function testDecryptedContentAudio(): void
    {
        $this->_testDecryptedStream('AUDIO', false);
    }

    /**
     * Test using DecryptedStream class for IMAGE
     */
    public function testDecryptedContentImage(): void
    {
        $this->_testDecryptedStream('IMAGE', false);
    }

    /**
     * Test using DecryptedStream class for VIDEO
     */
    public function testDecryptedContentVideo(): void
    {
        $this->_testDecryptedStream('VIDEO', false);
    }

    /**
     * Test using DecryptedStream class for AUDIO
     */
    public function testEncryptedStreamAudio(): void
    {
        $this->_testEncryptedStream('AUDIO');
    }

    /**
     * Test using DecryptedStream class for IMAGE
     */
    public function testEncryptedStreamImage(): void
    {
        $this->_testEncryptedStream('IMAGE');
    }

    /**
     * Test using DecryptedStream class for VIDEO
     */
    public function testEncryptedStreamVideo(): void
    {
        $this->_testEncryptedStream('VIDEO');
    }

//    public function testSidecar()
//    {
//
//        $sidecarGenerator = new SidecarGenerator();
//
//// Generate sidecar from encrypted data
//        $sidecar = $sidecarGenerator->generate(
//            $encryptedData,
//            $macKey,  // Get from MediaKey::getMacKey()
//            $iv       // Get from MediaKey::getIv()
//        );
//
//// Or from a file stream
//        $sidecar = $sidecarGenerator->generateFromStream(
//            $fileHandle,
//            $macKey,
//            $iv,
//            $length   // Optional: process only first N bytes
//        );
//    }

    /**
     * Generic test using DecryptedStream class
     * @param string $mediaType
     * @param bool $stream
     */
    private function _testDecryptedStream(string $mediaType, bool $stream = true): void
    {
        $encryptedFile = "{$this->samplesDir}/{$mediaType}.encrypted";
        $keyFile = "{$this->samplesDir}/{$mediaType}.key";
        $originalFile = "{$this->samplesDir}/{$mediaType}.original";

        // Read mediaKey (raw binary - NOT Base64 encoded)
        $mediaKey = file_get_contents($keyFile);

        // Create decrypted stream
        $decryptedStream = (new DecryptedStreamFactory())->createFromFile($encryptedFile, $mediaKey, $mediaType);

        // Read all decrypted content
        if ($stream) {
            $decryptedData = '';
            while (!$decryptedStream->eof()) {
                $decryptedData .= $decryptedStream->read(8192);
            }
        } else {
            $decryptedData = $decryptedStream->getContents();
        }

        // Close stream
        $decryptedStream->close();
        // Compare with original
        $originalData = file_get_contents($originalFile);
        $this->assertEquals(md5($originalData), md5($decryptedData),
            "DecryptedStream result does not match original for {$mediaType}"
        );
    }

    /**
     * Test round-trip encryption/decryption
     * @param string $mediaType
     */
    public function _testEncryptedStream(string $mediaType): void
    {
        $encryptedFile = "{$this->samplesDir}/{$mediaType}.encrypted";
        $keyFile = "{$this->samplesDir}/{$mediaType}.key";
        $originalFile = "{$this->samplesDir}/{$mediaType}.original";

        // Read mediaKey (raw binary - NOT Base64 encoded)
        $mediaKey = file_get_contents($keyFile);

        // Create temporary file for encrypted output
        $tempEncrypted = tempnam(sys_get_temp_dir(), 'encrypted_');

        try {
            // Encrypt
            $originalStream = fopen($originalFile, 'rb');
            $encryptStream = fopen($tempEncrypted, 'wb');
            $this->assertNotNull($encryptStream);

            (new EncryptedStreamFactory())->create(
                new Stream($encryptStream),
                $mediaKey,
                $mediaType
            )->readAndWrite(new Stream($originalStream));

            $this->assertEquals(
                md5(file_get_contents($encryptedFile)),
                md5(file_get_contents($tempEncrypted)),
            );

        } finally {
//             Cleanup
            if (file_exists($tempEncrypted)) {
                unlink($tempEncrypted);
            }
        }
    }
}

