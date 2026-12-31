<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

/**
 * Report where a timed submission matched without retaining the submitted code.
 *
 * Atomically advance the active credential to matchedStep only while its
 * version and last accepted step still equal the inputs to verification.
 * Distinguish a missing history from step zero and reject a lost update.
 * Grant access only after the transaction commits.
 *
 * A signed offset helps diagnose clock skew. The same offset can recur at
 * different times, so it cannot identify a previously accepted position.
 *
 * @see TimeBasedCodeVerifier::verify()
 */
final readonly class TimeStepMatch
{
    /**
     * Pair the selected step with its distance from the verifier's current step.
     *
     * For example, a previous-interval match at step 9 when the server is at
     * step 10 carries matchedStep 9 and offsetSteps -1. The duration of that
     * offset in seconds depends on the enrolled period.
     *
     * @internal Returned only after checking the full window against the caller's history.
     *
     * @param int $matchedStep Absolute index of the latest eligible matching interval.
     * @param int $offsetSteps Matched step minus the current step, measured in whole intervals.
     */
    public function __construct(public int $matchedStep, public int $offsetSteps)
    {
    }
}
