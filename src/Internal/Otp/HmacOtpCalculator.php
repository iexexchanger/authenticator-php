<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Compute decimal responses from an authenticated message using RFC 4226 dynamic truncation.
 *
 * HOTP and TOTP authenticate a moving factor. OCRA and Scan supply protocol-specific messages. All
 * four paths share the same extraction and decimal padding rules.
 *
 * @internal
 */
final class HmacOtpCalculator
{
    /**
     * Serialize the moving factor as eight bytes in network byte order before computing HMAC.
     *
     * @param SharedSecret $secret Key for this credential.
     * @param int $counter Absolute event counter or time step, including zero.
     * @param HmacAlgorithm $algorithm Digest selected by the issuing profile.
     * @param int $digits Validated decimal width from the profile.
     *
     * @return string Decimal code with leading zeros restored.
     *
     * @throws InvalidCounterException If a negative value would be encoded as an unsigned counter.
     */
    public static function forCounter(
        #[\SensitiveParameter] SharedSecret $secret,
        int $counter,
        HmacAlgorithm $algorithm,
        int $digits,
    ): string {
        if ($counter < 0) {
            throw new InvalidCounterException('The counter must be non-negative.');
        }

        $movingFactor = pack('J', $counter);

        return self::forMessage($secret, $movingFactor, $algorithm, $digits);
    }

    /**
     * Select a four-byte slice using the low nibble of the final digest byte.
     *
     * The high bit of the selected integer is cleared before reducing it to the requested decimal
     * width. All supported digests contain enough bytes for the largest offset.
     *
     * @param SharedSecret $secret Original key shared with the device.
     * @param string $message Complete binary input in the selected protocol's byte order.
     * @param HmacAlgorithm $algorithm Digest mandated by the protocol.
     * @param int $digits Validated output width of six, seven or eight digits.
     *
     * @return string Fixed-width decimal representation of the truncated value.
     */
    public static function forMessage(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $message,
        HmacAlgorithm $algorithm,
        int $digits,
    ): string {
        $digest = hash_hmac($algorithm->value, $message, $secret->revealBytes(), true);
        $truncatedValue = self::dynamicTruncation($digest);
        $modulus = 10 ** $digits;
        $decimalCode = $truncatedValue % $modulus;

        return str_pad((string) $decimalCode, $digits, '0', STR_PAD_LEFT);
    }

    /**
     * Extract the 31-bit unsigned value specified by RFC 4226, section 5.3.
     *
     * The last four bits select the starting byte. The remaining bytes are combined
     * most significant first, with the sign bit removed only from the first byte.
     *
     * @param string $digest A complete binary SHA-1, SHA-256 or SHA-512 HMAC.
     *
     * @return int The non-negative value before reducing it to the requested decimal width.
     */
    private static function dynamicTruncation(#[\SensitiveParameter] string $digest): int
    {
        $offset = ord($digest[-1]) & 0x0f;

        $firstByte = ord($digest[$offset]) & 0x7f;
        $secondByte = ord($digest[$offset + 1]);
        $thirdByte = ord($digest[$offset + 2]);
        $fourthByte = ord($digest[$offset + 3]);

        return ($firstByte << 24)
            | ($secondByte << 16)
            | ($thirdByte << 8)
            | $fourthByte;
    }
}
