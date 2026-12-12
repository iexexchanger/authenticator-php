<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Internal\Otp\TimeBasedCodes;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;

/**
 * Issue and verify iEX letters-v1 codes using uppercase ASCII letters.
 *
 * The calculation rejects biased byte values and uses a dedicated HMAC domain. Verification preserves
 * the case of each submitted character.
 */
final readonly class LetterCodes extends TimeBasedCodes
{
    /**
     * Bind this module to the settings selected for the device.
     *
     * @param LetterCodeProfile $profile Validated parameters for iEX letters-v1 codes using uppercase ASCII letters.
     */
    public function __construct(private LetterCodeProfile $profile)
    {
    }

    /**
     * Read the number of uppercase letters provisioned on the device.
     *
     * @return LetterCodeProfile The original letters-v1 settings for this module.
     */
    public function profile(): LetterCodeProfile
    {
        return $this->profile;
    }
}
