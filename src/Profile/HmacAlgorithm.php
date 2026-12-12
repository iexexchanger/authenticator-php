<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

/**
 * Identify the three HMAC digests supported by the TOTP engine.
 *
 * The backed value is the algorithm name accepted by hash_hmac(). Registration links use its uppercase
 * spelling. HOTP and the versioned iEX formats select their own fixed digest.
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
