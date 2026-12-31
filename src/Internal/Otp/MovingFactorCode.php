<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Calculate one candidate independently of how a service selects eligible positions.
 *
 * Both a time step and an event counter are absolute integers. Keeping the
 * encoding behind this contract lets generation and the window search use
 * the same algorithm without passing replay state into either calculation.
 *
 * @internal
 */
interface MovingFactorCode
{
    /**
     * Number of ASCII characters in a complete candidate. The verifier can
     * reject a different byte length before entering the comparison loop.
     */
    public int $width { get; }

    /**
     * Reproduce the exact bytes a device displays for one moving factor.
     *
     * The caller determines which positions may be checked. A calculation
     * must leave the credential and its acceptance history unchanged.
     *
     * @param SharedSecret $secret Key validated for the selected profile by the calling resource.
     * @param int $position Absolute counter or step, including position zero.
     *
     * @return string Fixed-width ASCII text, preserving case and any leading zeros.
     *
     * @throws InvalidCounterException If the moving factor is negative.
     * @throws CodeGenerationException If the protocol cannot produce a valid candidate.
     */
    public function calculate(#[\SensitiveParameter] SharedSecret $secret, int $position): string;
}
