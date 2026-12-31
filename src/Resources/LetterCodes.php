<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Internal\Otp\TextCodeCalculator;
use IEXExchanger\Authenticator\Internal\Otp\TextFormat;
use IEXExchanger\Authenticator\Internal\Otp\TimeBasedCodes;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;

/**
 * Enroll and verify uppercase iEX letters-v1 credentials.
 *
 * This format authenticates the display length and uses a fixed 30-second
 * interval. Submit the original characters without locale-specific case folding.
 */
final readonly class LetterCodes extends TimeBasedCodes
{
    /**
     * Select the letters-only domain before generating keys or accepting setup links.
     *
     * Every supported width uses the same time base. Binding both choices
     * here keeps the display algorithm independent of the verifier's clock.
     *
     * @param LetterCodeProfile $profile Number of letters provisioned for this credential.
     */
    public function __construct(private LetterCodeProfile $profile)
    {
        parent::__construct(
            algorithm: new TextCodeCalculator(TextFormat::LettersV1, $profile->length),
            periodSeconds: TextCodeCalculator::PERIOD_SECONDS,
        );
    }

    /**
     * Inspect the enrolled width used for both candidate generation and URI import.
     *
     * The profile identifies the letters-only protocol even when a mixed
     * credential on the same device happens to use the same symbol count.
     *
     * @return LetterCodeProfile Original policy for the letters-v1 protocol.
     */
    public function profile(): LetterCodeProfile
    {
        return $this->profile;
    }
}
