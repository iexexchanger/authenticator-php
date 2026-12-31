<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Distinguish general binary key limits from a protocol's fixed-key policy.
 *
 * Profiles define the size of a newly issued key. Existing standard numeric
 * credentials can use another supported size, while iEX and challenge profiles
 * bind their keys to a single exact byte count.
 *
 * @internal
 */
final class SecretLengthPolicy
{
    private const int MIN_BYTES = 16;
    public const int MAX_BYTES = 1024;

    /**
     * Check the decoded size common to every key representation.
     *
     * A manual Base32 value has a different length from the binary key, so
     * the public import operations converge here only after any decoding.
     *
     * @param int $byteLength Number of raw octets supplied to the key wrapper.
     *
     * @return void Successful completion admits the key to general processing.
     *
     * @throws InvalidSecretException If fewer than 16 or more than 1,024 bytes were supplied.
     */
    public static function validate(int $byteLength): void
    {
        if ($byteLength < self::MIN_BYTES || $byteLength > self::MAX_BYTES) {
            throw new InvalidSecretException('A key must contain between 16 and 1024 bytes.');
        }
    }

    /**
     * Require the selected protocol's key size at both import and calculation time.
     *
     * Standard HOTP and non-strict TOTP preserve an existing issuer's key.
     * Other credentials use the same byte count for issuance and restoration,
     * independent of code width, account labels or URI metadata.
     *
     * @param SharedSecret $secret Binary material already within the shared import bounds.
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Trusted settings.
     *
     * @return void Successful completion permits this protocol to use the supplied key.
     *
     * @throws InvalidSecretException If the key length differs from the fixed profile size.
     */
    public static function validateForProfile(
        #[\SensitiveParameter] SharedSecret $secret,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
    ): void {
        if ($profile instanceof HotpProfile || ($profile instanceof TotpProfile && !$profile->requiresIexKey)) {
            return;
        }

        if (strlen($secret->revealBytes()) !== $profile->secretBytes()) {
            throw new InvalidSecretException('Key length does not match the selected profile.');
        }
    }
}
