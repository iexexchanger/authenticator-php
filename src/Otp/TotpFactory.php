<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Otp\TimeBasedCodes;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Preserve the profile selectors used by applications written against version 0.1.0.
 *
 * The configured Totp module inherits these selectors so a caller with a TotpFactory parameter
 * can still accept the result of Authenticator::totp(). Each selection creates an independent
 * module and leaves the current one unchanged. New code can supply a profile at the entry point.
 *
 * @see \IEXExchanger\Authenticator\Authenticator::totp()
 */
readonly class TotpFactory extends TimeBasedCodes
{
    private TotpProfile $profile;

    /**
     * Bind the requested issuer profile or the default iEX policy for new registrations.
     *
     * @param TotpProfile|null $profile Original settings for an existing credential, if supplied.
     */
    public function __construct(?TotpProfile $profile = null)
    {
        $this->profile = $profile ?? TotpProfile::iex();
    }

    /**
     * Read the selected TOTP settings without issuing a credential.
     *
     * @return TotpProfile Algorithm, width, period and key policy used for this module.
     */
    final public function profile(): TotpProfile
    {
        return $this->profile;
    }

    /**
     * Select the iEX preset for a credential issued under the service's strict key policy.
     *
     * The device must use SHA-256, eight decimal digits and a 30-second interval. Imported secrets
     * must contain exactly 32 bytes, even when a different length would work with a generic TOTP
     * implementation.
     *
     * @return Totp A verifier that enforces the iEX key length on every calculation.
     */
    public function iex(): Totp
    {
        return new Totp(TotpProfile::iex());
    }

    /**
     * Select the conventional six-digit TOTP settings for an issuer using HMAC-SHA-1.
     *
     * New registrations receive a 20-byte key. Existing standard credentials keep their original key
     * and use the same 30-second time step.
     *
     * @return Totp A verifier for the conventional SHA-1 profile.
     */
    public function compatible(): Totp
    {
        return new Totp(TotpProfile::compatible());
    }

    /**
     * Use the settings chosen by an issuer that specifies its own TOTP parameters.
     *
     * The application must obtain these values from the trusted enrollment record. Changing any of
     * them during verification changes the expected result.
     *
     * @param HmacAlgorithm $algorithm HMAC digest agreed with the device.
     * @param int $digits Width of the decimal code, including leading zeros.
     * @param int $periodSeconds Number of Unix seconds in a single time step.
     *
     * @return Totp An independent verifier bound to these settings.
     *
     * @throws InvalidProfileException If the width is outside 6–8 or the period is outside 1–4,294,967,295 seconds.
     */
    public function custom(HmacAlgorithm $algorithm, int $digits, int $periodSeconds): Totp
    {
        $profile = new TotpProfile(
            algorithm: $algorithm,
            digits: $digits,
            periodSeconds: $periodSeconds,
        );

        return new Totp($profile);
    }
}
