<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Exception\TimeOverflowException;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Internal\Verification\MatchingPositions;
use IEXExchanger\Authenticator\Otp\OneTimeCode;
use IEXExchanger\Authenticator\Otp\TimedCode;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\TimeBasedCodeVerifier;
use IEXExchanger\Authenticator\Verification\TimeStepMatch;
use IEXExchanger\Authenticator\Verification\TimeStepWindow;

/**
 * Keep the time and replay rules identical across numeric and text credentials.
 *
 * The concrete resource binds one issuer profile to an encoder and a period.
 * Each operation receives its own key, timestamp and optional acceptance history.
 * No field can remember the last user or the previous verification outcome.
 *
 * @internal
 */
abstract readonly class TimeBasedCodes implements TimeBasedCodeVerifier
{
    use ProvisionsCredentials;

    /**
     * Bind an encoder at construction so window searches use exactly the generation policy.
     *
     * @param MovingFactorCode $algorithm Encoder selected by the resource from its validated profile.
     * @param int $periodSeconds Duration of one step in whole seconds since the Unix epoch.
     */
    protected function __construct(private MovingFactorCode $algorithm, private int $periodSeconds)
    {
    }

    /**
     * Provide the same settings to enrollment, profile-checked import and key validation.
     *
     * Each concrete resource returns its own narrow profile type. The common
     * operations can therefore apply key policy without inspecting an algorithm.
     *
     * @return TotpProfile|MixedCodeProfile|LetterCodeProfile Original immutable profile selected by the issuer.
     */
    abstract public function profile(): TotpProfile|MixedCodeProfile|LetterCodeProfile;

    /**
     * Issue one fresh credential for a pending device registration.
     *
     * Persist the returned key and settings together. Confirm the first code
     * against that key before enabling the device. A subsequent enrollment
     * creates an independent credential even when both labels are identical.
     *
     * @param string $issuer Display name of the service issuing the registration.
     * @param string $accountName Device label without the issuer prefix.
     * @param string|null $searchDomain Optional hostname for local device search.
     *
     * @return Enrollment Normalized identity, profile, fresh secret and equivalent setup URI.
     *
     * @throws InvalidEnrollmentException If a label or the optional search domain is invalid.
     * @throws CodeGenerationException If secure key generation fails.
     */
    final public function enroll(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $accountName,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return new Enrollment(
            profile: $this->profile(),
            secret: $this->generateSecret(),
            issuer: $issuer,
            label: $accountName,
            searchDomain: $searchDomain,
        );
    }

    /**
     * Generate a code and all display timing data from a single trusted instant.
     *
     * The interval starts at validFrom and excludes expiresAt. At the expiration
     * second a new call selects the next step. No wall clock is sampled internally.
     *
     * @param SharedSecret $secret Original key associated with this credential.
     * @param int $unixSeconds Whole Unix seconds supplied by the host.
     *
     * @return TimedCode A protected code, its absolute step and the exact interval boundaries.
     *
     * @throws InvalidTimeException If the timestamp precedes the epoch.
     * @throws TimeOverflowException If the expiration second cannot be represented.
     * @throws InvalidSecretException If the original key violates the bound profile.
     * @throws CodeGenerationException If the algorithm cannot produce a candidate.
     */
    final public function generate(#[\SensitiveParameter] SharedSecret $secret, int $unixSeconds): TimedCode
    {
        $interval = $this->interval($secret, $unixSeconds);
        $code = $this->algorithm->calculate($secret, $interval->step);

        return new TimedCode(
            code: new OneTimeCode($code),
            timeStep: $interval->step,
            validFrom: $interval->validFrom,
            expiresAt: $interval->expiresAt,
        );
    }

    /**
     * Check the entire eligible window and select its latest fresh match.
     *
     * The earliest match decides whether the code could be a replay. If it was
     * consumed, a later collision cannot rescue the submission. On success the
     * application must atomically advance the stored step before granting access.
     *
     * @param SharedSecret $secret Profile-specific key for the credential being verified.
     * @param string $code Submitted bytes in their original case and width.
     * @param int $unixSeconds Trusted server time sampled once, in whole seconds.
     * @param int|null $lastAcceptedStep Highest consumed step, including zero, or null for no history.
     * @param TimeStepWindow|null $window Independent drift allowances, or null for the current interval only.
     *
     * @return TimeStepMatch|null Latest eligible step and offset, or null for a mismatch or replay.
     *
     * @throws InvalidTimeException If time or the supplied acceptance history is negative.
     * @throws TimeOverflowException If the current interval cannot be represented in full.
     * @throws InvalidSecretException If the key is incompatible with the profile.
     * @throws CodeGenerationException If the algorithm cannot evaluate the whole search.
     */
    #[\NoDiscard]
    final public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $unixSeconds,
        ?int $lastAcceptedStep = null,
        ?TimeStepWindow $window = null,
    ): ?TimeStepMatch {
        $interval = $this->interval($secret, $unixSeconds);

        if ($lastAcceptedStep !== null && $lastAcceptedStep < 0) {
            throw new InvalidTimeException('The last accepted step must be non-negative.');
        }

        $matches = MatchingPositions::search(
            algorithm: $this->algorithm,
            secret: $secret,
            code: $code,
            start: $interval->firstStep($window),
            end: $interval->lastStep($window),
        );

        if ($matches === null) {
            return null;
        }

        if ($lastAcceptedStep !== null && $matches->first <= $lastAcceptedStep) {
            return null;
        }

        return new TimeStepMatch(
            matchedStep: $matches->last,
            offsetSteps: $matches->last - $interval->step,
        );
    }

    /**
     * Validate the key once before generating or comparing any codes.
     *
     * @param SharedSecret $secret Credential supplied for this call alone.
     * @param int $unixSeconds Trusted second used to select the current interval.
     *
     * @return TimeInterval Representable step and bounds without any retained key material.
     *
     * @throws InvalidTimeException If the timestamp is negative.
     * @throws TimeOverflowException If the interval would end outside the supported time range.
     * @throws InvalidSecretException If the selected profile requires a different key size.
     */
    private function interval(#[\SensitiveParameter] SharedSecret $secret, int $unixSeconds): TimeInterval
    {
        SecretLengthPolicy::validateForProfile($secret, $this->profile());

        return new TimeInterval($unixSeconds, $this->periodSeconds);
    }
}
