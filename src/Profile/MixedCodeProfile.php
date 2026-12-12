<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Otp\CodeWidth;

/**
 * Specify the output width for iEX mixed-v1 codes containing at least one letter and one digit.
 *
 * The device and service include the requested length in the HMAC input. The default alphabet omits
 * easily confused symbols.
 */
final readonly class MixedCodeProfile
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
}
