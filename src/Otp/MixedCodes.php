<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Internal\Otp\TimeBasedCodes;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;

/**
 * Issue and verify iEX mixed-v1 codes containing at least one letter and one digit.
 *
 * The device and service include the requested length in the HMAC input. The default alphabet omits
 * easily confused symbols.
 */
final readonly class MixedCodes extends TimeBasedCodes
{
    /**
     * Bind this module to the settings selected for the device.
     *
     * @param MixedCodeProfile $profile Validated output length for the enrolled mixed-v1 credential.
     */
    public function __construct(private MixedCodeProfile $profile)
    {
    }

    /**
     * Read the authenticated output length used for each mixed code.
     *
     * @return MixedCodeProfile The original mixed-v1 settings for this module.
     */
    public function profile(): MixedCodeProfile
    {
        return $this->profile;
    }
}
