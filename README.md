# WhatsApp Crypto

[![Latest Version](https://img.shields.io/packagist/v/bariew/whatsapp-crypto.svg)](https://packagist.org/packages/bariew/whatsapp-crypto)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![PHP Version](https://img.shields.io/badge/php-^7.4|^8.0-8892BF.svg)](https://packagist.org/packages/bariew/whatsapp-crypto)

PSR-7 stream decorators for WhatsApp-style encryption and decryption of media files. This library implements the same encryption algorithm used by WhatsApp to encrypt images, videos, audio, and documents.

## Features

- **Stream-based encryption/decryption**: Uses PSR-7 stream decorators for memory-efficient processing
- **WhatsApp-compatible**: Implements the exact same encryption algorithm as WhatsApp
- **Chunk-based MAC generation**: Supports sidecar file generation for streaming scenarios
- **No external dependencies**: Only requires PHP extensions that are commonly available
- **Well-tested**: Comprehensive unit and integration tests with sample files

## Installation

Install the package via Composer:

```bash
composer require bariew/whatsapp-crypto
```

## Requirements

- PHP 7.4 or higher
- `ext-openssl` extension
- `ext-hash` extension
- `psr/http-message` (^1.0 or ^2.0)
- `guzzlehttp/psr7` (^2.0)

## Quick Start

### Encrypting a File

```php
use GuzzleHttp\Psr7\Stream;
use bariew\WhatsAppCrypto\Factory\EncryptedStreamFactory;
use bariew\WhatsAppCrypto\Enum\MediaType;

// Your 32-byte mediaKey (raw binary)
$mediaKey = random_bytes(32);

// Open the source file and encrypted output
$sourceStream = fopen('/path/to/original/file.jpg', 'rb');
$encryptedStream = fopen('/path/to/encrypted/file.encrypted', 'wb');

$encryptedPsr7Stream = new Stream($encryptedStream);

// Create encrypted stream
$encryptor = new EncryptedStreamFactory();
$encrypted = $encryptor->create($encryptedPsr7Stream, $mediaKey, MediaType::IMAGE);

// Encrypt the file
$encrypted->readAndWrite(new Stream($sourceStream));
```

### Decrypting a File

```php
use GuzzleHttp\Psr7\Stream;
use bariew\WhatsAppCrypto\Factory\DecryptedStreamFactory;
use bariew\WhatsAppCrypto\Enum\MediaType;

// Your 32-byte mediaKey (raw binary)
$mediaKey = file_get_contents('/path/to/file.key');
$decryptedStream = fopen('/path/to/decrypted/file.jpg', 'wb');

// Create decrypted stream
$decryptor = new DecryptedStreamFactory();
$decrypted = $decryptor->createFromFile('/path/to/encrypted/file.encrypted', $mediaKey, MediaType::IMAGE);

// Decrypt the file
while (!$decrypted->eof()) {
    fwrite($decryptedStream, $decrypted->read(8192));
}
$decrypted->close();
```


## Testing

Run the test suite:

```bash
composer test
```

The project includes integration tests with sample files for AUDIO, IMAGE, and VIDEO media types.

### Sample Files

The `samples/` directory contains test files:
- `*.original` - Original unencrypted files
- `*.encrypted` - Encrypted versions using WhatsApp-compatible encryption
- `*.key` - The 32-byte mediaKeys used for encryption
- `VIDEO.sidecar` - Example sidecar file for chunk-based verification

## Security Considerations

- **MAC Truncation**: WhatsApp uses the first 10 bytes of HMAC-SHA256. This is a deliberate design choice for compactness, though it reduces the theoretical security margin.
- **Timing-Safe Comparison**: The library uses `hash_equals()` for MAC verification to prevent timing attacks.
- **Key Management**: Keep your mediaKeys secure. Anyone with the mediaKey can decrypt the corresponding media.

## License

This package is open-source software licensed under the [MIT license](https://opensource.org/licenses/MIT).

## Credits

This implementation is based on the WhatsApp encryption protocol as documented in various reverse-engineering efforts and the Signal protocol specifications.

