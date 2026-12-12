<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Compare HOTP submissions against a caller-owned counter.
 *
 * The result describes where a unique match occurred. Applying the proposed next counter exactly once
 * is the application's responsibility.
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
     * @param string $submittedCode Decimal code with its original width and leading zeros.
     * @param int $expectedCounter First position still eligible for acceptance.
     * @param int $lookAhead Additional positions to check, from zero to ten.
     *
     * @return CounterMatch|null Matched and next positions, or null if the input has no unique match.
     *
     * @throws InvalidCounterException If the expected counter is negative.
     * @throws CounterExhaustedException If the expected counter cannot advance.
     * @throws InvalidProfileException If the requested forward range is invalid.
     */
    #[\NoDiscard]
    public function matchCode(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $submittedCode,
        int $expectedCounter,
        int $lookAhead = 0,
    ): ?CounterMatch;
}
