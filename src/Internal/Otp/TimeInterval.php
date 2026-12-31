<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Exception\TimeOverflowException;
use IEXExchanger\Authenticator\Verification\TimeStepWindow;

/**
 * Locate a complete time interval without reading a clock or consulting a credential.
 *
 * An interval includes its first second and excludes its end. A verifier may
 * inspect neighboring steps only if their own exclusive ends are representable.
 * This rule keeps every accepted position usable for both generation and display.
 *
 * @internal
 */
final readonly class TimeInterval
{
    public int $step;
    public int $validFrom;
    public int $expiresAt;
    private int $lastCompleteStep;

    /**
     * Derive all timestamps from one whole second supplied by the caller.
     *
     * At most floor(PHP_INT_MAX / period) complete intervals fit after the
     * epoch. Their zero-based indices end one position earlier. Checking that
     * index before multiplication keeps PHP from promoting a boundary to float.
     *
     * @param int $unixSeconds Non-negative Unix time in seconds.
     * @param int $periodSeconds Positive duration guaranteed by the selected profile.
     *
     * @throws InvalidTimeException If the supplied second precedes the epoch.
     * @throws TimeOverflowException If this interval cannot be represented in full.
     */
    public function __construct(int $unixSeconds, int $periodSeconds)
    {
        if ($unixSeconds < 0) {
            throw new InvalidTimeException('Unix time must be non-negative.');
        }

        $this->step = intdiv($unixSeconds, $periodSeconds);
        $this->lastCompleteStep = intdiv(PHP_INT_MAX, $periodSeconds) - 1;

        if ($this->step > $this->lastCompleteStep) {
            throw new TimeOverflowException('The end of the interval exceeds the supported time range.');
        }

        $this->validFrom = $this->step * $periodSeconds;
        $this->expiresAt = $this->validFrom + $periodSeconds;
    }

    /**
     * Include earlier steps only as far back as the epoch.
     *
     * At step zero any backward allowance is unavailable. Leave the other
     * side of the window unchanged when clipping the lower bound.
     *
     * @param TimeStepWindow|null $window Caller-approved skew, or null for the current interval only.
     *
     * @return int First eligible step. Zero remains eligible even at the start of a wide window.
     */
    public function firstStep(?TimeStepWindow $window): int
    {
        $past = $window->pastSteps ?? 0;

        return max(0, $this->step - $past);
    }

    /**
     * Clip the forward distance before adding it to the current step.
     *
     * Even with one-second intervals, the loop can safely increment past
     * the final candidate because its exclusive end fits in a PHP integer.
     *
     * @param TimeStepWindow|null $window Caller-approved skew, or null for the current interval only.
     *
     * @return int Last eligible step, with room for a representable expiration second.
     */
    public function lastStep(?TimeStepWindow $window): int
    {
        $future = $window->futureSteps ?? 0;
        $remaining = $this->lastCompleteStep - $this->step;

        return $this->step + min($future, $remaining);
    }
}
