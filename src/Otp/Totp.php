<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Issue and verify numeric codes according to RFC 6238.
 *
 * The digest, width and period must match the values originally supplied to the device. The strict iEX
 * preset also requires exactly 32 key bytes. Extending the original selector type lets existing
 * consumers accept this module without changing their type declarations.
 */
final readonly class Totp extends TotpFactory
{
    /**
     * Bind this module to the settings selected for the device.
     *
     * @param TotpProfile $profile Validated parameters for numeric codes according to RFC 6238.
     */
    public function __construct(TotpProfile $profile)
    {
        parent::__construct($profile);
    }
}
