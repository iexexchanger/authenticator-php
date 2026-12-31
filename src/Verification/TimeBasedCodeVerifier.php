<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Exception\TimeOverflowException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Limit a sign-in or setup handler to verification of one time-based credential family.
 *
 * Pass the configured TOTP, mixed-v1 or letters-v1 resource selected from the
 * trusted device record. The handler can use one decision path across all
 * three protocols without issuing keys or generating display values.
 *
 * The caller supplies trusted time and acceptance history for each check.
 * A positive result still requires an atomic update in the application.
 */
interface TimeBasedCodeVerifier
{
    /**
     * Compare a code against every complete interval in the allowed window.
     *
     * A match at a previously accepted step invalidates the entire submission, even if a fresh step
     * produces the same string. Otherwise the highest matching step wins. Concurrent checks can
     * both succeed, so commit a match only if the credential version and lastAcceptedStep still
     * agree with the record used for this verification.
     *
     * @param SharedSecret $secret Key for the specific credential under review.
     * @param string $code Exact user input, including leading zeros and original letter case.
     * @param int $unixSeconds Trusted Unix second sampled by the application.
     * @param int|null $lastAcceptedStep Highest accepted step, including zero, or null before the first acceptance.
     * @param TimeStepWindow|null $window Allowed clock skew. Null restricts the check to the current step.
     *
     * @return TimeStepMatch|null Matching step and offset, or null for an invalid, unmatched or repeated code.
     *
     * @throws InvalidTimeException If the current time or the previous step is negative.
     * @throws TimeOverflowException If the end of the current interval is unrepresentable.
     * @throws InvalidSecretException If the key length conflicts with the selected profile.
     * @throws CodeGenerationException If any candidate in the allowed window cannot be calculated.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $unixSeconds,
        ?int $lastAcceptedStep = null,
        ?TimeStepWindow $window = null,
    ): ?TimeStepMatch;
}
