<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Internal\Verification\CounterMatcher;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\CounterBasedCodeVerifier;
use IEXExchanger\Authenticator\Verification\CounterMatch;

/**
 * Generate and check event-based codes using the RFC 4226 SHA-1 profile.
 *
 * The service supplies a counter for each calculation. A single module can therefore verify separate
 * credentials without sharing a cursor between accounts.
 */
final readonly class Hotp implements CounterBasedCodeVerifier
{
    use ProvisionsCredentials;

    /**
     * Fix the output width for subsequent enrollment, generation and comparison.
     *
     * @param HotpProfile $profile Validated decimal width for this credential.
     */
    public function __construct(private HotpProfile $profile)
    {
    }

    /**
     * Read the issuer's decimal width independently of a device's current position.
     *
     * @return HotpProfile The immutable settings used to issue and verify counter-based codes.
     */
    public function profile(): HotpProfile
    {
        return $this->profile;
    }

    /**
     * Issue a new key and include an explicit starting position in the setup URI.
     *
     * The initial counter may be zero. At least one later position must be representable so that the
     * first successful check can advance the credential.
     *
     * @param string $issuer Service name displayed by the authenticator.
     * @param string $accountName Account label without the issuer prefix.
     * @param int $initialCounter First counter the device should use, defaulting to zero.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The new credential and the URI containing its starting position.
     *
     * @throws InvalidCounterException If the counter is negative.
     * @throws CounterExhaustedException If the counter is already at the integer limit.
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If key issuance fails.
     */
    public function enroll(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $accountName,
        int $initialCounter = 0,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return new Enrollment(
            profile: $this->profile,
            secret: $this->generateSecret(),
            issuer: $issuer,
            label: $accountName,
            initialCounter: $initialCounter,
            searchDomain: $searchDomain,
        );
    }

    /**
     * Calculate a code at an explicit event position without advancing the credential.
     *
     * The largest representable integer is valid for a standalone calculation. It cannot be consumed
     * by verify() because a subsequent counter would overflow.
     *
     * @param SharedSecret $secret Original key associated with the counter.
     * @param int $counter Non-negative event position to authenticate.
     *
     * @return OneTimeCode The decimal value padded to the configured width.
     *
     * @throws InvalidCounterException If the position is negative.
     */
    public function generate(#[\SensitiveParameter] SharedSecret $secret, int $counter): OneTimeCode
    {
        $code = HmacOtpCalculator::forCounter(
            secret: $secret,
            counter: $counter,
            algorithm: HmacAlgorithm::Sha1,
            digits: $this->profile->digits,
        );

        return new OneTimeCode($code);
    }

    /**
     * Check the submitted code and prepare the counter transition for the calling service.
     *
     * The search includes the expected position. Multiple matches are ambiguous and return null. The
     * result never changes the caller's counter automatically.
     *
     * @param SharedSecret $secret Key belonging to the counter being checked.
     * @param string $code Decimal code with its original width and leading zeros.
     * @param int $expectedCounter First position still eligible for acceptance.
     * @param int $lookAhead Additional positions to check, from zero to ten.
     *
     * @return CounterMatch|null Matched and next positions, or null if the input has no unique match.
     *
     * @throws InvalidCounterException If the expected counter is negative.
     * @throws CounterExhaustedException If the expected counter cannot advance.
     * @throws InvalidProfileException If the requested forward range is invalid.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $expectedCounter,
        int $lookAhead = 0,
    ): ?CounterMatch {
        return CounterMatcher::find(
            secret: $secret,
            submittedCode: $code,
            digits: $this->profile->digits,
            expectedCounter: $expectedCounter,
            lookAhead: $lookAhead,
        );
    }

    /**
     * Issue an event-based registration using the explicitly supplied first counter.
     *
     * @see self::enroll()
     *
     * @param string $issuer Service name displayed by the authenticator.
     * @param string $accountName Account label without the issuer prefix.
     * @param int $initialCounter First counter the device should use.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The new credential and the URI containing its starting position.
     *
     * @throws InvalidCounterException If the counter is negative.
     * @throws CounterExhaustedException If the counter is already at the integer limit.
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If key issuance fails.
     */
    public function createEnrollment(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $accountName,
        int $initialCounter,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return $this->enroll(
            issuer: $issuer,
            accountName: $accountName,
            initialCounter: $initialCounter,
            searchDomain: $searchDomain,
        );
    }

    /**
     * Return the original decimal HOTP value without consuming the supplied counter.
     *
     * @see self::generate()
     *
     * @param SharedSecret $secret Original key associated with the counter.
     * @param int $counter Non-negative event position to authenticate.
     *
     * @return OneTimeCode The decimal value padded to the configured width.
     *
     * @throws InvalidCounterException If the position is negative.
     */
    public function codeForCounter(#[\SensitiveParameter] SharedSecret $secret, int $counter): OneTimeCode
    {
        return $this->generate($secret, $counter);
    }

    /**
     * Preserve the counter verifier contract, including its named submission argument.
     *
     * @see self::verify()
     *
     * @param SharedSecret $secret Key belonging to the counter being checked.
     * @param string $submittedCode Decimal code with its original width and leading zeros.
     * @param int $expectedCounter First position still eligible for acceptance.
     * @param int $lookAhead Additional positions to check, from zero to ten.
     *
     * @return CounterMatch|null Matched and next positions, or null if the input has no unique match.
     *
     * @throws InvalidCounterException If the expected counter is negative.
     * @throws CounterExhaustedException If the expected counter cannot advance.
     * @throws InvalidProfileException If the requested forward range is invalid.
     */
    #[\NoDiscard]
    public function matchCode(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $submittedCode,
        int $expectedCounter,
        int $lookAhead = 0,
    ): ?CounterMatch {
        return $this->verify(
            secret: $secret,
            code: $submittedCode,
            expectedCounter: $expectedCounter,
            lookAhead: $lookAhead,
        );
    }
}
