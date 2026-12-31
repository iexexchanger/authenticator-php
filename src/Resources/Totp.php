<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Internal\Otp\TimeBasedCodes;
use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Enroll and verify numeric RFC 6238 credentials with a single issuer policy.
 *
 * The digest, width and period must agree with the device. The strict iEX key
 * policy is chosen by the application because an ordinary TOTP URI cannot
 * distinguish it from a custom profile with the same public parameters.
 */
final readonly class Totp extends TimeBasedCodes
{
    /**
     * Derive both the numeric encoder and the step duration from the selected policy.
     *
     * Use the original profile for an existing device. Selecting another
     * digest or duration here would change the value expected at sign-in.
     *
     * @param TotpProfile $profile Original trusted settings for this group of credentials.
     */
    public function __construct(private TotpProfile $profile)
    {
        parent::__construct(
            algorithm: new HmacOtpCalculator($profile->algorithm, $profile->digits),
            periodSeconds: $profile->periodSeconds,
        );
    }

    /**
     * Inspect the active settings without generating or exposing a credential.
     *
     * Keep the returned key policy with the enrollment record. The public
     * parameters alone cannot reconstruct the strict iEX import requirement.
     *
     * @return TotpProfile Digest, decimal width, period and trusted import policy.
     */
    public function profile(): TotpProfile
    {
        return $this->profile;
    }
}
