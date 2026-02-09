<?php

declare(strict_types=1);

namespace bariew\WhatsAppCrypto\Stream;

use bariew\WhatsAppCrypto\Crypto\AesCbc;
use bariew\WhatsAppCrypto\Crypto\Hmac;
use Psr\Http\Message\StreamInterface;
use bariew\WhatsAppCrypto\Crypto\MediaKey;
use bariew\WhatsAppCrypto\Enum\MediaType;

/**
 * Abstract base class for encrypted/decrypted stream decorators
 */
abstract class AbstractStream implements StreamInterface
{
    /**
     * Length of MAC in bytes
     */
    protected const MAC_LENGTH = 10;

    /**
     * @var StreamInterface The underlying stream
     */
    protected StreamInterface $stream;

    /**
     * @var string The mediaKey (32 bytes)
     */
    protected string $mediaKey;

    /**
     * @var string The media type (IMAGE, VIDEO, AUDIO, DOCUMENT)
     */
    protected string $mediaType;

    /**
     * @var string The expanded mediaKey (112 bytes)
     */
    protected string $mediaKeyExpanded;

    /**
     * @var string The IV (16 bytes)
     */
    protected string $iv;

    /**
     * @var string The cipher key (32 bytes)
     */
    protected string $cipherKey;

    /**
     * @var string The MAC key (32 bytes)
     */
    protected string $macKey;

    /**
     * @var MediaKey MediaKey handler instance
     */
    protected MediaKey $mediaKeyHandler;

    /**
     * @var bool Whether the stream has been detached
     */
    protected bool $detached = false;

    /**
     * @var AesCbc AES-CBC implementation
     */
    protected AesCbc $aesCbc;

    /**
     * @var Hmac HMAC implementation
     */
    protected Hmac $hmac;


    /**
     * Constructor
     *
     * @param StreamInterface $stream The underlying stream
     * @param string $mediaKey The mediaKey (32 bytes)
     * @param string $mediaType The media type (IMAGE, VIDEO, AUDIO, DOCUMENT)
     * @throws \InvalidArgumentException If mediaKey is not 32 bytes or mediaType is invalid
     */
    public function __construct(StreamInterface $stream, string $mediaKey, string $mediaType)
    {
        if (strlen($mediaKey) !== 32) {
            throw new \InvalidArgumentException(
                sprintf('mediaKey must be 32 bytes, got %d bytes', strlen($mediaKey))
            );
        }

        if (!MediaType::isValid($mediaType)) {
            throw new \InvalidArgumentException(
                sprintf('Invalid media type: %s', $mediaType)
            );
        }

        $this->stream = $stream;
        $this->mediaKey = $mediaKey;
        $this->mediaType = $mediaType;

        // Initialize mediaKey handler and derive keys
        $this->mediaKeyHandler = new MediaKey();
        $applicationInfo = MediaType::getApplicationInfo($mediaType);
        $this->mediaKeyExpanded = $this->mediaKeyHandler->expand($mediaKey, $applicationInfo);
        $this->iv = $this->mediaKeyHandler->getIv($this->mediaKeyExpanded);
        $this->cipherKey = $this->mediaKeyHandler->getCipherKey($this->mediaKeyExpanded);
        $this->macKey = $this->mediaKeyHandler->getMacKey($this->mediaKeyExpanded);

        $this->aesCbc = new AesCbc();
        $this->hmac = new Hmac();
    }

    /**
     * {@inheritdoc}
     */
    public function __toString(): string
    {
        try {
            if ($this->isSeekable()) {
                $this->seek(0);
            }
            return $this->getContents();
        } catch (\Throwable $e) {
            return '';
        }
    }

    /**
     * {@inheritdoc}
     */
    public function close(): void
    {
        if (!$this->detached) {
            $this->stream->close();
        }
    }

    /**
     * {@inheritdoc}
     */
    public function detach()
    {
        $this->detached = true;
        return $this->stream->detach();
    }

    /**
     * {@inheritdoc}
     */
    public function getSize(): ?int
    {
        if ($this->detached) {
            return null;
        }
        return $this->stream->getSize();
    }

    /**
     * {@inheritdoc}
     */
    public function tell(): int
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }
        return $this->stream->tell();
    }

    /**
     * {@inheritdoc}
     */
    public function eof(): bool
    {
        if ($this->detached) {
            return true;
        }
        return $this->stream->eof();
    }

    /**
     * {@inheritdoc}
     */
    public function isSeekable(): bool
    {
        if ($this->detached) {
            return false;
        }
        return $this->stream->isSeekable();
    }

    /**
     * {@inheritdoc}
     */
    public function seek($offset, $whence = SEEK_SET): void
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }
        $this->stream->seek($offset, $whence);
    }

    /**
     * {@inheritdoc}
     */
    public function rewind(): void
    {
        $this->seek(0);
    }

    /**
     * {@inheritdoc}
     */
    public function isWritable(): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function write($string): int
    {
        throw new \RuntimeException('Stream is not writable');
    }

    /**
     * {@inheritdoc}
     */
    public function isReadable(): bool
    {
        if ($this->detached) {
            return false;
        }
        return $this->stream->isReadable();
    }

    /**
     * {@inheritdoc}
     */
    public function read($length): string
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }
        return $this->stream->read($length);
    }

    /**
     * {@inheritdoc}
     */
    public function getContents(): string
    {
        if ($this->detached) {
            throw new \RuntimeException('Stream is detached');
        }
        return $this->stream->getContents();
    }

    /**
     * {@inheritdoc}
     */
    public function getMetadata($key = null)
    {
        if ($this->detached) {
            return $key ? null : [];
        }
        return $this->stream->getMetadata($key);
    }

    /**
     * Get the underlying stream
     *
     * @return StreamInterface
     */
    public function getStream(): StreamInterface
    {
        return $this->stream;
    }

    /**
     * Get the mediaKey
     *
     * @return string
     */
    public function getMediaKey(): string
    {
        return $this->mediaKey;
    }

    /**
     * Get the media type
     *
     * @return string
     */
    public function getMediaType(): string
    {
        return $this->mediaType;
    }

    /**
     * Get the IV
     *
     * @return string
     */
    public function getIv(): string
    {
        return $this->iv;
    }

    /**
     * Get the cipher key
     *
     * @return string
     */
    public function getCipherKey(): string
    {
        return $this->cipherKey;
    }

    /**
     * Get the MAC key
     *
     * @return string
     */
    public function getMacKey(): string
    {
        return $this->macKey;
    }

    /**
     * Get the mediaKey handler
     *
     * @return MediaKey
     */
    public function getMediaKeyHandler(): MediaKey
    {
        return $this->mediaKeyHandler;
    }
}

