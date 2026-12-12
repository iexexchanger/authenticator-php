<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Verification;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Internal\Otp\TimeStepCalculator;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\TimeStepMatch;
use IEXExchanger\Authenticator\Verification\TimeStepWindow;

/**
 * Compare a submitted code across an independently bounded past and future window.
 *
 * A previously accepted step takes precedence over a fresh collision. This prevents the same displayed
 * code from being accepted again under the next matching step.
 *
 * @internal
 */
final class TimeStepMatcher
{
    /**
     * Visit every complete interval in chronological order, including the epoch when applicable.
     *
     * The last eligible match is the highest one. A match at or below the supplied prior step
     * disqualifies the whole result, even if the same text also occurs in a later interval.
     *
     * @param TimeStepCalculator $calculator Current interval and algorithm for this credential.
     * @param SharedSecret $secret Validated key used to calculate each candidate.
     * @param string $submittedCode Exact submitted bytes, without trimming or case conversion.
     * @param int|null $lastAcceptedStep Last step accepted by the caller, or null when no history is available.
     * @param TimeStepWindow|null $window Allowed clock drift, or null to check only the current step.
     *
     * @return TimeStepMatch|null Highest eligible match and signed offset, or null on rejection.
     *
     * @throws InvalidTimeException If the caller supplies a negative previous step.
     * @throws CodeGenerationException If text generation fails.
     */
    #[\NoDiscard]
    public static function find(
        TimeStepCalculator $calculator,
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $submittedCode,
        ?int $lastAcceptedStep,
        ?TimeStepWindow $window,
    ): ?TimeStepMatch {
        if ($lastAcceptedStep !== null && $lastAcceptedStep < 0) {
            throw new InvalidTimeException('The last accepted step must be non-negative.');
        }

        if (strlen($submittedCode) !== $calculator->width) {
            return null;
        }

        $currentStep = $calculator->timeStep;
        $firstStep = $currentStep;
        $lastStep = $currentStep;

        if ($window !== null) {
            $firstStep = max(0, $currentStep - $window->pastSteps);
            $remainingSteps = $calculator->lastCompleteStep - $currentStep;
            $lastStep = $currentStep + min($window->futureSteps, $remainingSteps);
        }

        $matchedStep = null;
        $alreadyAccepted = false;

        for ($step = $firstStep; $step <= $lastStep; ++$step) {
            $expected = $calculator->codeForStep($secret, $step);

            if (!hash_equals($expected, $submittedCode)) {
                continue;
            }

            if ($lastAcceptedStep !== null && $step <= $lastAcceptedStep) {
                $alreadyAccepted = true;
            } else {
                $matchedStep = $step;
            }
        }

        if ($alreadyAccepted || $matchedStep === null) {
            return null;
        }

        return new TimeStepMatch(
            matchedStep: $matchedStep,
            offsetSteps: $matchedStep - $currentStep,
        );
    }
}
