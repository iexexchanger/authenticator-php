<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Internal\Verification\CounterRange;
use IEXExchanger\Authenticator\Internal\Verification\MatchingPositions;
use IEXExchanger\Authenticator\Otp\OneTimeCode;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\CounterBasedCodeVerifier;
use IEXExchanger\Authenticator\Verification\CounterMatch;

/**
 * Provision and verify event-based RFC 4226 credentials with an application-owned counter.
 *
 * A resource keeps only the numeric profile. The host loads the expected
 * position for each request and atomically advances it after a unique match.
 * Two calls with the same inputs are independent and return the same decision.
 */
final readonly class Hotp implements CounterBasedCodeVerifier
{
    use ProvisionsCredentials;

    private HmacOtpCalculator $algorithm;

    /**
     * Fix SHA-1 and the device's enrolled width for generation and verification.
     *
     * Each resource can be reused across devices with this width because the
     * encoder has no reference to a device key or an event position.
     *
     * @param HotpProfile $profile Trusted settings supplied when constructing the resource.
     */
    public function __construct(private HotpProfile $profile)
    {
        $this->algorithm = new HmacOtpCalculator(HmacAlgorithm::Sha1, $profile->digits);
    }

    /**
     * Expose the issuance policy independently of any device's current position.
     *
     * The same profile is used to validate imported links. A link's initial
     * counter belongs to its registration and never changes this policy.
     *
     * @return HotpProfile Original decimal width used to encode the registration.
     */
    public function profile(): HotpProfile
    {
        return $this->profile;
    }

    /**
     * Create a setup URI with a fresh credential and its first usable position.
     *
     * Zero is a valid starting point. The highest signed integer is reserved
     * for exhaustion because the first accepted event must have a successor.
     *
     * @param string $issuer Service name displayed next to the credential.
     * @param string $accountName Account label without the issuer prefix.
     * @param int $initialCounter Position the device should use for its first event.
     * @param string|null $searchDomain Optional hostname for local device search.
     *
     * @return Enrollment New key and canonical URI carrying the same counter.
     *
     * @throws InvalidCounterException If the first position is negative.
     * @throws CounterExhaustedException If the initial counter cannot advance.
     * @throws InvalidEnrollmentException If the supplied identity or search domain is invalid.
     * @throws CodeGenerationException If secure key issuance fails.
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
     * Calculate the exact displayed value without consuming an event.
     *
     * Standalone generation accepts the entire non-negative integer range,
     * including PHP_INT_MAX. Verification additionally requires a successor.
     *
     * @param SharedSecret $secret Key originally issued to this device.
     * @param int $counter Absolute event position supplied by the caller.
     *
     * @return OneTimeCode Protected decimal value with leading zeros preserved.
     *
     * @throws InvalidCounterException If the position is below zero.
     * @throws CodeGenerationException If the digest cannot be truncated.
     */
    public function generate(#[\SensitiveParameter] SharedSecret $secret, int $counter): OneTimeCode
    {
        return new OneTimeCode($this->algorithm->calculate($secret, $counter));
    }

    /**
     * Require one unambiguous match across the full resynchronization window.
     *
     * If the match skips unused positions, nextCounter follows the actual match.
     * Store it only when the persisted counter still equals expectedCounter.
     * Losing that race means the caller must reject this attempt.
     *
     * @param SharedSecret $secret Original HOTP key for the verified credential.
     * @param string $code Submitted decimal text, including all leading zeros.
     * @param int $expectedCounter Earliest position still eligible for acceptance.
     * @param int $lookAhead Additional counters to check, from zero through ten.
     *
     * @return CounterMatch|null Unique match and successor, or null on mismatch or ambiguity.
     *
     * @throws InvalidCounterException If the expected position is negative.
     * @throws CounterExhaustedException If the stored position cannot advance.
     * @throws InvalidProfileException If the forward allowance is outside the supported range.
     * @throws CodeGenerationException If the algorithm cannot evaluate the entire window.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $expectedCounter,
        int $lookAhead = 0,
    ): ?CounterMatch {
        $range = new CounterRange(first: $expectedCounter, lookAhead: $lookAhead);
        $matches = MatchingPositions::search(
            algorithm: $this->algorithm,
            secret: $secret,
            code: $code,
            start: $range->first,
            end: $range->last,
        );

        if ($matches === null || $matches->first !== $matches->last) {
            return null;
        }

        return new CounterMatch($matches->first);
    }
}
