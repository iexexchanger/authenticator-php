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
use IEXExchanger\Authenticator\Internal\Verification\TimeStepMatcher;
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
 * Share the enrollment and verification rules common to TOTP and both iEX text formats.
 *
 * The profile fixes the algorithm and output width. The calling application supplies the key and a
 * single trusted time sample per calculation. No account state survives a call.
 *
 * @internal
 */
abstract readonly class TimeBasedCodes implements TimeBasedCodeVerifier
{
    use ProvisionsCredentials;

    /**
     * Restrict the shared calculation path to credentials driven by Unix time.
     *
     * @return TotpProfile|MixedCodeProfile|LetterCodeProfile The same settings used for enrollment.
     */
    abstract public function profile(): TotpProfile|MixedCodeProfile|LetterCodeProfile;

    /**
     * Prepare setup data for a new device or a deliberate key rotation.
     *
     * Every call issues a fresh key and builds its URI from the same profile. Confirm the first
     * submitted code with that key before enabling the credential in the application.
     *
     * @param string $issuer Service name displayed alongside the account on the device.
     * @param string $accountName Account label without the issuer prefix.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The generated key, normalized labels, profile and canonical setup URI.
     *
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If the new key could not be generated.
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
     * Calculate the active code and report its inclusive start and exclusive expiration time.
     *
     * A single timestamp determines all fields, so crossing a clock boundary during the call cannot
     * combine the previous code with the next expiration time.
     *
     * @param SharedSecret $secret Key originally provisioned for this credential.
     * @param int $unixSeconds Non-negative Unix time in seconds, independent of the default time zone.
     *
     * @return TimedCode A fixed-width code and the half-open interval in which it is valid.
     *
     * @throws InvalidTimeException If the timestamp precedes the Unix epoch.
     * @throws TimeOverflowException If the exclusive interval end exceeds the PHP integer range.
     * @throws InvalidSecretException If the profile requires a different key length.
     * @throws CodeGenerationException If a text format exhausts its permitted candidates.
     */
    final public function generate(#[\SensitiveParameter] SharedSecret $secret, int $unixSeconds): TimedCode
    {
        $calculator = new TimeStepCalculator($this->profile(), $secret, $unixSeconds);
        $code = $calculator->codeForStep($secret, $calculator->timeStep);

        return new TimedCode(
            code: new OneTimeCode($code),
            timeStep: $calculator->timeStep,
            validFrom: $calculator->validFrom,
            expiresAt: $calculator->expiresAt,
        );
    }

    /**
     * Check the supplied code using the same profile and time arithmetic as generate().
     *
     * A match at a previously accepted step invalidates the entire submission, even if a fresh step
     * produces the same string. Otherwise the highest matching step wins. Two parallel checks with
     * identical inputs can both succeed.
     *
     * @param SharedSecret $secret Key for the specific credential under review.
     * @param string $code Exact user input, including leading zeros and original letter case.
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
    final public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $unixSeconds,
        ?int $lastAcceptedStep = null,
        ?TimeStepWindow $window = null,
    ): ?TimeStepMatch {
        $calculator = new TimeStepCalculator($this->profile(), $secret, $unixSeconds);

        return TimeStepMatcher::find(
            calculator: $calculator,
            secret: $secret,
            submittedCode: $code,
            lastAcceptedStep: $lastAcceptedStep,
            window: $window,
        );
    }

    /**
     * Issue a registration for a timed credential using the existing issuer and account arguments.
     *
     * @see self::enroll()
     *
     * @param string $issuer Service name displayed alongside the account on the device.
     * @param string $accountName Account label without the issuer prefix.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The generated key, normalized labels, profile and canonical setup URI.
     *
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If the new key could not be generated.
     */
    final public function createEnrollment(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $accountName,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return $this->enroll($issuer, $accountName, $searchDomain);
    }

    /**
     * Calculate the original fixed-width value and the time boundaries that contain the supplied second.
     *
     * @see self::generate()
     *
     * @param SharedSecret $secret Key originally provisioned for this credential.
     * @param int $unixSeconds Non-negative Unix time in seconds, independent of the default time zone.
     *
     * @return TimedCode A fixed-width code and the half-open interval in which it is valid.
     *
     * @throws InvalidTimeException If the timestamp precedes the Unix epoch.
     * @throws TimeOverflowException If the exclusive interval end exceeds the PHP integer range.
     * @throws InvalidSecretException If the profile requires a different key length.
     * @throws CodeGenerationException If a text format exhausts its permitted candidates.
     */
    final public function codeAt(#[\SensitiveParameter] SharedSecret $secret, int $unixSeconds): TimedCode
    {
        return $this->generate($secret, $unixSeconds);
    }

    /**
     * Check a submitted value while preserving named calls to the time-based verification interface.
     *
     * @see self::verify()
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
    final public function matchCode(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $submittedCode,
        int $unixSeconds,
        ?int $lastAcceptedStep = null,
        ?TimeStepWindow $window = null,
    ): ?TimeStepMatch {
        return $this->verify(
            secret: $secret,
            code: $submittedCode,
            unixSeconds: $unixSeconds,
            lastAcceptedStep: $lastAcceptedStep,
            window: $window,
        );
    }
}
