<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Internal\Otp\TextCodeCalculator;
use IEXExchanger\Authenticator\Internal\Otp\TextFormat;
use IEXExchanger\Authenticator\Internal\Otp\TimeBasedCodes;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;

/**
 * Enroll and verify iEX mixed-v1 credentials containing both letters and digits.
 *
 * The width is part of the authenticated input. Generate each width directly
 * from its enrolled profile, since shortening another code would change its meaning.
 */
final readonly class MixedCodes extends TimeBasedCodes
{
    /**
     * Bind the mixed alphabet and its fixed interval to this enrollment policy.
     *
     * Width is chosen once from the issuer's settings. The submitted code
     * cannot change how many symbols the verifier expects.
     *
     * @param MixedCodeProfile $profile Symbol count selected by the issuing service.
     */
    public function __construct(private MixedCodeProfile $profile)
    {
        parent::__construct(
            algorithm: new TextCodeCalculator(TextFormat::MixedV1, $profile->length),
            periodSeconds: TextCodeCalculator::PERIOD_SECONDS,
        );
    }

    /**
     * Read the same symbol count used in the setup URI and authenticated message.
     *
     * The returned profile can be reused for other devices of this format.
     * Keys and previously accepted positions remain specific to each device.
     *
     * @return MixedCodeProfile Immutable settings for the mixed-v1 protocol.
     */
    public function profile(): MixedCodeProfile
    {
        return $this->profile;
    }
}
