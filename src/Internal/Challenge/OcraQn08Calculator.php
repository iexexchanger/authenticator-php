<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Construct the QN08 message defined by the RFC 6287 interoperability vectors.
 *
 * The suite identifier includes a terminating zero byte. The question occupies a fixed 128-byte field,
 * with hexadecimal padding applied before packing.
 *
 * @internal
 */
final class OcraQn08Calculator
{
    private const string SUITE = "OCRA-1:HOTP-SHA1-6:QN08\0";

    /**
     * Authenticate the exact question field using HMAC-SHA-1.
     *
     * Right-padding the hexadecimal digits preserves the placement of an odd final nibble. Padding the
     * decimal string or the packed bytes would change the resulting message.
     *
     * @param SharedSecret $secret Validated 20-byte OCRA key.
     * @param string $question Eight ASCII digits checked by the public module.
     *
     * @return string A six-digit response with any leading zeros preserved.
     */
    public static function response(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $question,
    ): string {
        $hexadecimal = dechex((int) $question);
        $padded = str_pad($hexadecimal, 256, '0', STR_PAD_RIGHT);
        $message = self::SUITE . pack('H*', $padded);

        return HmacOtpCalculator::forMessage($secret, $message, HmacAlgorithm::Sha1, 6);
    }
}
