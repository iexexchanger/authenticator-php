<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

/**
 * Identify the three HMAC digests supported by the TOTP engine.
 *
 * An enum keeps the issuer's allowed algorithms independent of any additional
 * names supported by the local hash provider. Its lowercase value is passed
 * to hash_hmac(), while setup links use the uppercase protocol spelling.
 */
enum HmacAlgorithm: string
{
    case Sha1 = 'sha1';
    case Sha256 = 'sha256';
    case Sha512 = 'sha512';

    /**
     * Choose the size of a freshly generated TOTP key from the digest output size.
     *
     * This rule applies to issuance. Importing a standard credential preserves the original bytes.
     *
     * @return 20|32|64 Number of random bytes to request before Base32 encoding.
     */
    public function secretBytes(): int
    {
        return match ($this) {
            self::Sha1 => 20,
            self::Sha256 => 32,
            self::Sha512 => 64,
        };
    }
}
