<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

/**
 * Report a successful time-based comparison without retaining the submitted code.
 *
 * The application can use the absolute step to enforce one-time acceptance. The signed offset is
 * useful for diagnosing clock drift and must not replace the absolute step.
 */
final readonly class TimeStepMatch
{
    /**
     * Capture the position found within the requested verification window.
     *
     * @param int $matchedStep Absolute step measured from Unix epoch zero. Zero is a valid match.
     * @param int $offsetSteps Matched step minus current step. A negative value means the code is older.
     */
    public function __construct(public int $matchedStep, public int $offsetSteps)
    {
    }
}
