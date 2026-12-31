<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Give a verification handler a narrow contract for event-based credentials.
 *
 * Supply a resource with the original HOTP width. Each call starts from the
 * device's stored counter, regardless of earlier checks on the same resource.
 * A forward search can resynchronize a device that has skipped events.
 *
 * Two concurrent checks can agree on the same position. Only the application
 * can ensure the proposed transition commits once for that credential.
 */
interface CounterBasedCodeVerifier
{
    /**
     * Find a unique match from the expected counter through the permitted forward positions.
     *
     * The search includes the expected position. Multiple matches are ambiguous and return null. The
     * result never changes the caller's counter automatically.
     *
     * @param SharedSecret $secret Key belonging to the counter being checked.
     * @param string $code Decimal code with its original width and leading zeros.
     * @param int $expectedCounter First position still eligible for acceptance.
     * @param int $lookAhead Additional positions to check, from zero to ten.
     *
     * @return CounterMatch|null Matched and next positions, or null if the input has no unique match.
     *
     * @throws InvalidCounterException If the expected counter is negative.
     * @throws CounterExhaustedException If the expected counter cannot advance.
     * @throws InvalidProfileException If the requested forward range is invalid.
     * @throws CodeGenerationException If any candidate in the allowed range cannot be calculated.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $expectedCounter,
        int $lookAhead = 0,
    ): ?CounterMatch;
}
