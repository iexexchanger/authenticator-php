<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Enforce the distinction between standard OTP key sizes and fixed iEX key sizes.
 *
 * All lengths refer to binary data. A 32-character Base32 string represents only 20 bytes and cannot
 * satisfy a 32-byte profile.
 *
 * @internal
 */
final class SecretLengthPolicy
{
    public const int MAX_BYTES = 1024;

    /**
     * Check the import limits shared by the standard TOTP and HOTP profiles.
     *
     * @param int $byteLength Length after decoding any transport representation.
     *
     * @return void
     *
     * @throws InvalidSecretException If the key falls outside the supported range of 16 to 1,024 bytes.
     */
    public static function validate(int $byteLength): void
    {
        if ($byteLength < 16 || $byteLength > self::MAX_BYTES) {
            throw new InvalidSecretException('A key must contain between 16 and 1024 bytes.');
        }
    }

    /**
     * Determine the number of random bytes to issue before encoding a setup key.
     *
     * Standard numeric credentials use the digest output size. The two text protocols
     * use SHA-256 independently of the number of characters shown to the user.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Selected protocol.
     *
     * @return 20|32|64 The size of a newly issued key in bytes.
     */
    public static function issuanceBytes(
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
    ): int {
        if ($profile instanceof TotpProfile) {
            return $profile->algorithm->secretBytes();
        }

        if ($profile instanceof HotpProfile) {
            return HmacAlgorithm::Sha1->secretBytes();
        }

        if ($profile instanceof ChallengeProfile) {
            return $profile->secretBytes();
        }

        return HmacAlgorithm::Sha256->secretBytes();
    }

    /**
     * Enforce fixed protocol sizes at enrollment, import and calculation time.
     *
     * SharedSecret has already checked the general byte limits. Standard HOTP and TOTP
     * accept the issuer's original size within those limits. Fixed-size profiles reject
     * any other length before a response is calculated.
     *
     * @param SharedSecret $secret Key in its original binary representation.
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Trusted policy.
     *
     * @return void
     *
     * @throws InvalidSecretException If a fixed-size profile requires a different number of bytes.
     */
    public static function validateForProfile(
        #[\SensitiveParameter] SharedSecret $secret,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
    ): void {
        if ($profile instanceof HotpProfile) {
            return;
        }

        if ($profile instanceof TotpProfile && !$profile->requiresIexKey) {
            return;
        }

        $requiredBytes = self::issuanceBytes($profile);

        if (strlen($secret->revealBytes()) !== $requiredBytes) {
            throw new InvalidSecretException('Key length does not match the selected profile.');
        }
    }
}
