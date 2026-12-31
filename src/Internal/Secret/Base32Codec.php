<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use ParagonIE\ConstantTime\Base32;
use RangeException;

/**
 * Define one manual-key representation for the SDK's transport boundaries.
 *
 * A decoder can accept multiple spellings for the same bytes. Restrict
 * those variations to ASCII case and valid RFC 4648 padding by comparing
 * each input with a freshly encoded representation.
 *
 * @internal
 */
final class Base32Codec
{
    /**
     * Encode the same bytes for manual entry, setup links or recovery display.
     *
     * These channels share the uppercase alphabet and omit terminal padding.
     * No grouping characters or line breaks are introduced by the SDK.
     *
     * @param string $bytes Validated key material or fresh recovery entropy.
     *
     * @return string Uppercase, unpadded Base32 ready for its transport field.
     */
    public static function encode(#[\SensitiveParameter] string $bytes): string
    {
        return Base32::encodeUpperUnpadded($bytes);
    }

    /**
     * Bound decoding work, verify the spelling and immediately wrap the binary key.
     *
     * Each five input bytes occupy eight padded characters. The last block may
     * also represent an overlong credential, so the binary import rule still
     * applies after decoding. A round trip rejects nonzero unused bits.
     *
     * @param string $encoded Original setup text or once-decoded URI parameter.
     *
     * @return SharedSecret A protected credential validated independently of its eventual profile.
     *
     * @throws InvalidSecretException If the spelling, padding, trailing bits or key length are invalid.
     */
    public static function decodeKey(#[\SensitiveParameter] string $encoded): SharedSecret
    {
        $maximumBlocks = intdiv(SecretLengthPolicy::MAX_BYTES + 4, 5);

        if ($encoded === '' || strlen($encoded) > $maximumBlocks * 8) {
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

        return new SharedSecret($bytes);
    }
}
