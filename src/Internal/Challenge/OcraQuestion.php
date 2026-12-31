<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

/**
 * Encode the sole OCRA suite supported by the mobile enrollment format.
 *
 * QN08 represents eight decimal characters on screen and a fixed 128-byte question in
 * the authenticated input. Questions are supplied by the service for a specific action.
 *
 * @internal
 */
final class OcraQuestion
{
    private const string SUITE = 'OCRA-1:HOTP-SHA1-6:QN08';
    private const int QUESTION_BYTES = 128;

    /**
     * Build the exact RFC 6287 message for an eight-digit numeric question.
     *
     * Validation precedes integer conversion so short questions cannot acquire missing
     * leading zeros. Pad the hexadecimal string on the right before packing. This places
     * an odd final nibble in the high half of its byte, as the reference vectors require.
     *
     * @param string $question Original eight ASCII digits stored by the issuer.
     *
     * @return string|null Suite identifier, NUL separator and question field, or null for an invalid question.
     */
    public static function message(#[\SensitiveParameter] string $question): ?string
    {
        if (strlen($question) !== 8 || preg_match('/\A[0-9]+\z/', $question) !== 1) {
            return null;
        }

        $hexDigits = dechex((int) $question);
        $questionField = str_pad($hexDigits, self::QUESTION_BYTES * 2, '0', STR_PAD_RIGHT);

        return self::SUITE . "\0" . pack('H*', $questionField);
    }
}
