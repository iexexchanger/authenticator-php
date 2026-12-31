<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Otp\CodeWidth;

/**
 * Specify the output width for decimal codes according to RFC 4226.
 *
 * The algorithm is fixed to SHA-1. The application passes the current counter separately for each
 * credential.
 */
final readonly class HotpProfile
{
    /**
     * Validate the width before it can influence key issuance or code calculation.
     *
     * @param int $digits Number of decimal digits shown on the device.
     *
     * @throws InvalidProfileException If the requested width is outside the supported range of 6–8.
     */
    public function __construct(public int $digits)
    {
        CodeWidth::assertSupported($digits);
    }

    /**
     * Use the SHA-1 output size when issuing a new counter-based credential.
     *
     * The number of displayed digits and the starting counter have no effect
     * on this size. A standard import keeps the key supplied by its issuer.
     *
     * @return 20 Number of fresh bytes used for RFC 4226 enrollment.
     */
    public function secretBytes(): int
    {
        return 20;
    }
}
