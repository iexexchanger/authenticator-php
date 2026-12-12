<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;

/**
 * Keep the supported output sizes consistent across numeric OTP and iEX text profiles.
 *
 * The protocol determines the alphabet and the way a width is encoded in a setup link.
 * After decoding, each supported profile must be representable on the same device.
 *
 * @internal
 */
final class CodeWidth
{
    /**
     * Reject unsupported widths before a module can issue a key or calculate a code.
     *
     * @param int $width Number of output characters, including any leading zeros.
     *
     * @return void
     *
     * @throws InvalidProfileException If the width falls outside the inclusive device range.
     */
    public static function assertSupported(int $width): void
    {
        if ($width < 6 || $width > 8) {
            throw new InvalidProfileException('The code must contain 6, 7 or 8 characters.');
        }
    }
}
