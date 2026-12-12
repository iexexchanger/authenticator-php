<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use ParagonIE\ConstantTime\Base32;
use RangeException;

/**
 * Provide a single canonical RFC 4648 representation for registration keys and recovery values.
 *
 * Only the import path accepts lowercase input or terminal padding. Re-encoding catches aliases that a
 * permissive decoder could otherwise map to the same binary value.
 *
 * @internal
 */
final class Base32Codec
{
    /**
     * Encode raw bytes in the form used for manual setup and URI query parameters.
     *
     * @param string $bytes Binary input, independent of the application's character encoding.
     *
     * @return string Uppercase Base32 with no trailing equals signs.
     */
    public static function encode(#[\SensitiveParameter] string $bytes): string
    {
        return Base32::encodeUpperUnpadded($bytes);
    }

    /**
     * Validate the encoded size before allocating decoder buffers, then verify the canonical spelling.
     *
     * A padded input is compared with the padded representation. An unpadded input must round-trip
     * exactly after ASCII case folding. Key length policy runs on the decoded result.
     *
     * @param string $encoded Encoded key from a setup link or manual entry.
     *
     * @return string Decoded bytes ready for key length validation.
     *
     * @throws InvalidSecretException For malformed padding, invalid characters, excess length or nonzero unused bits.
     */
    public static function decode(#[\SensitiveParameter] string $encoded): string
    {
        $maxLength = intdiv(SecretLengthPolicy::MAX_BYTES + 4, 5) * 8;

        if ($encoded === '' || strlen($encoded) > $maxLength) {
            throw new InvalidSecretException('Base32 key length is outside the supported range.');
        }

        $uppercase = strtoupper($encoded);

        if (preg_match('/\A[A-Z2-7]++={0,6}\z/', $uppercase) !== 1) {
            throw new InvalidSecretException('Invalid Base32 alphabet or padding.');
        }

        try {
            $bytes = Base32::decodeUpper($uppercase);
        } catch (RangeException) {
            throw new InvalidSecretException('Invalid Base32 encoding.');
        }

        $canonical = str_ends_with($uppercase, '=')
            ? Base32::encodeUpper($bytes)
            : self::encode($bytes);

        if (!hash_equals($canonical, $uppercase)) {
            throw new InvalidSecretException('Non-canonical Base32 encoding.');
        }

        return $bytes;
    }
}
