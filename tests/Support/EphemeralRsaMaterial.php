<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;

/**
 * Test-only RSA material that keeps the PEM so a child HTTP process can load it.
 * Production {@see \Gemvc\Mesh\Identity\Crypto\RsaKeyPair} does not export the private PEM.
 */
final readonly class EphemeralRsaMaterial
{
    public function __construct(
        public string $privatePem,
        public string $publicPem,
    ) {
    }

    public static function generate(int $bits = RsaPublicKey::MINIMUM_BITS): self
    {
        if (!in_array($bits, [2048, 3072, 4096], true)) {
            throw new MembershipRejected('RSA key size must be 2048, 3072, or 4096 bits.');
        }
        while (openssl_error_string() !== false) {
        }
        $key = openssl_pkey_new([
            'private_key_bits' => $bits,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($key === false) {
            while (openssl_error_string() !== false) {
            }
            throw new MembershipRejected('RSA key generation failed.');
        }
        $privatePem = '';
        $exported = openssl_pkey_export($key, $privatePem);
        $details = openssl_pkey_get_details($key);
        while (openssl_error_string() !== false) {
        }
        if ($exported !== true || $privatePem === '' || !is_array($details)) {
            throw new MembershipRejected('RSA key generation failed.');
        }
        $publicPem = $details['key'] ?? null;
        if (!is_string($publicPem) || !str_contains($publicPem, 'PUBLIC KEY') || str_contains($publicPem, 'PRIVATE KEY')) {
            throw new MembershipRejected('RSA public key extraction failed.');
        }

        return new self($privatePem, $publicPem);
    }

    public function privateKey(): RsaPrivateKey
    {
        return new RsaPrivateKey($this->privatePem);
    }
}
