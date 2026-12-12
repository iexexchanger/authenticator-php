<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Exception\TimeOverflowException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Expose only the comparison needed by a sign-in or enrollment confirmation flow.
 *
 * The selected implementation determines the credential format. Callers can use this contract for
 * TOTP, mixed-v1 and letters-v1 without handling their calculation details.
 */
interface TimeBasedCodeVerifier
{
    /**
     * Compare a code against every complete interval in the allowed window.
     *
     * A match at a previously accepted step invalidates the entire submission, even if a fresh step
     * produces the same string. Otherwise the highest matching step wins. Two parallel checks with
     * identical inputs can both succeed.
     *
     * @param SharedSecret $secret Key for the specific credential under review.
     * @param string $submittedCode Exact user input, including leading zeros and original letter case.
     * @param int $unixSeconds Trusted Unix second sampled by the application.
     * @param int|null $lastAcceptedStep Highest accepted step for this credential, or null when unavailable.
     * @param TimeStepWindow|null $window Allowed clock skew. Null restricts the check to the current step.
     *
     * @return TimeStepMatch|null Matching step and offset, or null for an invalid, unmatched or repeated code.
     *
     * @throws InvalidTimeException If the current time or the previous step is negative.
     * @throws TimeOverflowException If the end of the current interval is unrepresentable.
     * @throws InvalidSecretException If the key length conflicts with the selected profile.
     * @throws CodeGenerationException If the text code candidate limit is reached.
     */
    #[\NoDiscard]
    public function matchCode(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $submittedCode,
        int $unixSeconds,
        ?int $lastAcceptedStep = null,
        ?TimeStepWindow $window = null,
    ): ?TimeStepMatch;
}
