<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;

/**
 * Define the amount of clock skew the service accepts around a trusted timestamp.
 *
 * The current interval is always included. With a 30-second profile and one
 * past step, a verification at second 60 can consider steps 1 and 2. The
 * default checks step 2 alone. The same settings also apply to text profiles.
 *
 * Every additional position expands the set of eligible values. Configure
 * drift from service policy and continue to enforce attempt limits and replay
 * checks for the credential.
 *
 * @see TimeBasedCodeVerifier::verify()
 */
final readonly class TimeStepWindow
{
    private const int MAX_STEPS_PER_DIRECTION = 2;

    /**
     * Validate both directions independently before a verification attempt.
     *
     * Both parameters count complete intervals. The verifier clips the resulting
     * range at the Unix epoch and the last representable expiration second.
     *
     * @param int $pastSteps Number of earlier intervals to include, from zero to two.
     * @param int $futureSteps Number of later intervals to include, from zero to two.
     *
     * @throws InvalidProfileException If either direction falls outside the supported range.
     */
    public function __construct(public int $pastSteps = 0, public int $futureSteps = 0)
    {
        if ($pastSteps < 0 || $pastSteps > self::MAX_STEPS_PER_DIRECTION) {
            throw new InvalidProfileException('The past window must be between 0 and 2 steps.');
        }

        if ($futureSteps < 0 || $futureSteps > self::MAX_STEPS_PER_DIRECTION) {
            throw new InvalidProfileException('The future window must be between 0 and 2 steps.');
        }
    }
}
