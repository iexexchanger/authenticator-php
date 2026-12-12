<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Exception\TimeOverflowException;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Derive the interval and the last representable step from a single trusted Unix timestamp.
 *
 * Both code generation and windowed comparison use the same boundary arithmetic. The key is checked
 * against the profile and is never retained in this object.
 *
 * @internal
 */
final readonly class TimeStepCalculator
{
    public int $timeStep;
    public int $lastCompleteStep;
    public int $validFrom;
    public int $expiresAt;
    public int $width;

    /**
     * Determine the current step and ensure that its exclusive end fits in a PHP integer.
     *
     * The upper limit is checked before addition. PHP would otherwise promote an overflowing integer
     * to a floating-point value and lose precision at the boundary.
     *
     * @param TotpProfile|MixedCodeProfile|LetterCodeProfile $profile Trusted time and width settings.
     * @param SharedSecret $secret Key to validate against the selected protocol.
     * @param int $unixSeconds Non-negative Unix timestamp in seconds.
     *
     * @throws InvalidTimeException If the input predates the Unix epoch.
     * @throws TimeOverflowException If only part of the current interval is representable.
     * @throws InvalidSecretException If the key has the wrong size.
     */
    public function __construct(
        private TotpProfile|MixedCodeProfile|LetterCodeProfile $profile,
        #[\SensitiveParameter] SharedSecret $secret,
        int $unixSeconds,
    ) {
        if ($unixSeconds < 0) {
            throw new InvalidTimeException('Unix time must be non-negative.');
        }

        SecretLengthPolicy::validateForProfile($secret, $profile);

        if ($profile instanceof TotpProfile) {
            $periodSeconds = $profile->periodSeconds;
            $this->width = $profile->digits;
        } else {
            // Both text protocols have a fixed period for every supported code width.
            $periodSeconds = 30;
            $this->width = $profile->length;
        }

        $this->timeStep = intdiv($unixSeconds, $periodSeconds);
        $this->lastCompleteStep = intdiv(PHP_INT_MAX - $periodSeconds, $periodSeconds);

        if ($this->timeStep > $this->lastCompleteStep) {
            throw new TimeOverflowException('The end of the interval exceeds the supported time range.');
        }

        $this->validFrom = $this->timeStep * $periodSeconds;
        $this->expiresAt = $this->validFrom + $periodSeconds;
    }

    /**
     * Calculate one candidate using the exact algorithm bound to this profile.
     *
     * @param SharedSecret $secret The same key that was validated for this calculation.
     * @param int $step Absolute index of a complete interval in the allowed search range.
     *
     * @return string Candidate in the profile's original case and width.
     *
     * @throws CodeGenerationException If text generation exhausts its attempts.
     * @throws InvalidCounterException If a numeric step is negative.
     */
    public function codeForStep(#[\SensitiveParameter] SharedSecret $secret, int $step): string
    {
        if ($this->profile instanceof TotpProfile) {
            return HmacOtpCalculator::forCounter(
                secret: $secret,
                counter: $step,
                algorithm: $this->profile->algorithm,
                digits: $this->width,
            );
        }

        if ($this->profile instanceof MixedCodeProfile) {
            return MixedV1Calculator::calculate($secret, $step, $this->width);
        }

        return LettersV1Calculator::calculate($secret, $step, $this->width);
    }
}
