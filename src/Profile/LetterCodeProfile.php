<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Otp\CodeWidth;

/**
 * Specify the output width for iEX letters-v1 codes using uppercase ASCII letters.
 *
 * The calculation rejects biased byte values and uses a dedicated HMAC domain. Verification preserves
 * the case of each submitted character.
 */
final readonly class LetterCodeProfile
{
    /**
     * Validate the width before it can influence key issuance or code calculation.
     *
     * @param int $length Number of symbols shown on the device.
     *
     * @throws InvalidProfileException If the requested width is outside the supported range of 6–8.
     */
    public function __construct(public int $length)
    {
        CodeWidth::assertSupported($length);
    }

    /**
     * Apply the fixed letters-v1 key length to both issuance and import.
     *
     * Display width affects the authenticated message. A shorter value on
     * screen still uses the entire original SHA-256 key.
     *
     * @return 32 Required length in raw bytes before Base32 conversion.
     */
    public function secretBytes(): int
    {
        return 32;
    }
}
