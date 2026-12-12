<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;

/**
 * Bound clock skew independently in each direction around the current time step.
 *
 * Both values count additional intervals. For a 30-second profile, one past step admits the
 * immediately preceding interval without allowing codes from the future.
 */
final readonly class TimeStepWindow
{
    /**
     * Set the inclusive search limits in whole steps of the selected profile.
     *
     * @param int $pastSteps Earlier intervals to consider, from zero to two.
     * @param int $futureSteps Later intervals to consider, from zero to two.
     *
     * @throws InvalidProfileException If either limit exceeds two steps or is negative.
     */
    public function __construct(public int $pastSteps = 0, public int $futureSteps = 0)
    {
        if ($pastSteps < 0 || $pastSteps > 2) {
            throw new InvalidProfileException('The past window must be between 0 and 2 steps.');
        }

        if ($futureSteps < 0 || $futureSteps > 2) {
            throw new InvalidProfileException('The future window must be between 0 and 2 steps.');
        }
    }
}
