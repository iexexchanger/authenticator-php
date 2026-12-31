<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Bind a validated challenge message to its enrolled key policy and fixed response settings.
 *
 * Both protocols produce decimal responses. Only their trusted profile selects the HMAC
 * algorithm and width. A submitted answer cannot select or override those parameters.
 *
 * @internal
 */
final class ChallengeResponse
{
    /**
     * Compare a fixed-width answer without exposing the calculated response to the caller.
     *
     * A mismatched key length indicates configuration trouble even for a malformed question.
     * An ineligible message returns false before HMAC runs. The caller still owns replay
     * protection and must consume the challenge with the action it authorizes.
     *
     * @param ChallengeProfile $profile Fixed suite selected by the public resource.
     * @param SharedSecret $secret Enrolled device key for the pending request.
     * @param string|null $message Eligible protocol bytes, or null when message validation failed.
     * @param string $response Submitted answer including all leading zeros.
     *
     * @return bool True only if the message is eligible and its full response matches.
     *
     * @throws CodeGenerationException If the response calculation cannot decode the selected digest word.
     * @throws InvalidSecretException If the supplied key is incompatible with the selected suite.
     */
    #[\NoDiscard]
    public static function matches(
        ChallengeProfile $profile,
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] ?string $message,
        #[\SensitiveParameter] string $response,
    ): bool {
        SecretLengthPolicy::validateForProfile($secret, $profile);

        [$algorithm, $digits] = match ($profile) {
            ChallengeProfile::OcraQn08 => [HmacAlgorithm::Sha1, 6],
            ChallengeProfile::ScanV1 => [HmacAlgorithm::Sha256, 8],
        };

        if ($message === null || strlen($response) !== $digits) {
            return false;
        }

        $expected = HmacOtpCalculator::forMessage(
            secret: $secret,
            message: $message,
            algorithm: $algorithm,
            digits: $digits,
        );

        return hash_equals($expected, $response);
    }
}
