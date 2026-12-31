<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;

/**
 * Decode untrusted URI components without form semantics or implicit type conversion.
 *
 * Delimiters belong to the encoded representation. Split each one before
 * decoding so a literal plus stays a plus and an escaped ampersand cannot
 * introduce another parameter.
 *
 * @internal
 */
final class LinkParameters
{
    /**
     * Enforce the format's exact field vocabulary and preserve original spelling.
     *
     * A field name is always literal. Only the first equals sign separates a
     * value, which preserves terminal Base32 padding. Text credential widths
     * are one literal digit on the wire, even before percent decoding.
     *
     * @param LinkFormat $format Authority that determines the accepted field names.
     * @param string $query Raw query following the first question mark.
     *
     * @return array<string, string> Unique decoded parameters including a mandatory setup key.
     *
     * @throws InvalidEnrollmentException For invalid names, duplicate or missing fields and malformed values.
     */
    public static function read(LinkFormat $format, #[\SensitiveParameter] string $query): array
    {
        $allowed = $format->fields();

        if (substr_count($query, '&') >= count($allowed)) {
            throw new InvalidEnrollmentException('Too many enrollment parameters.');
        }

        $parameters = [];
        $textProfile = $format === LinkFormat::Mixed || $format === LinkFormat::Letters;

        foreach (explode('&', $query) as $pair) {
            $separator = strpos($pair, '=');

            if ($separator === false || $separator === strlen($pair) - 1) {
                throw new InvalidEnrollmentException('Each enrollment parameter requires a value.');
            }

            $name = substr($pair, 0, $separator);

            if (!in_array($name, $allowed, true)) {
                throw new InvalidEnrollmentException('Unexpected parameter for this enrollment format.');
            }

            if (isset($parameters[$name])) {
                throw new InvalidEnrollmentException('Duplicate enrollment parameter.');
            }

            $encoded = substr($pair, $separator + 1);

            if ($textProfile && $name === 'digits' && strlen($encoded) !== 1) {
                throw new InvalidEnrollmentException('The iEX code length must be one literal digit.');
            }

            $parameters[$name] = self::decode($encoded);
        }

        if (!isset($parameters['secret'])) {
            throw new InvalidEnrollmentException('Missing enrollment key.');
        }

        return $parameters;
    }

    /**
     * Decode a single escaped component exactly once.
     *
     * Raw URL decoding accepts malformed escapes unchanged, so validate escape
     * boundaries explicitly before checking the resulting UTF-8 sequence.
     *
     * @param string $encoded One path component or query value, without structural delimiters.
     *
     * @return string Valid UTF-8 text retaining literal percent signs and plus signs.
     *
     * @throws InvalidEnrollmentException If an escape or the decoded byte sequence is malformed.
     */
    public static function decode(#[\SensitiveParameter] string $encoded): string
    {
        if (preg_match('/%(?![a-fA-F0-9]{2})/', $encoded) !== 0) {
            throw new InvalidEnrollmentException('Invalid percent escape in registration.');
        }

        $decoded = rawurldecode($encoded);

        if (preg_match('//u', $decoded) !== 1) {
            throw new InvalidEnrollmentException('Invalid UTF-8 in registration.');
        }

        return $decoded;
    }

    /**
     * Convert decimal fields only after an exact comparison against PHP's integer limit.
     *
     * Leading zeros are legal in standard OTP links. Removing them for the
     * comparison preserves zero while rejecting values that a cast would clamp.
     *
     * @param string $decimal Once-decoded counter, period or width.
     *
     * @return int Exact nonnegative integer suitable for profile and counter validation.
     *
     * @throws InvalidEnrollmentException If the text is nondecimal or larger than the platform maximum.
     */
    public static function decimal(#[\SensitiveParameter] string $decimal): int
    {
        if (preg_match('/\A[0-9]+\z/', $decimal) !== 1) {
            throw new InvalidEnrollmentException('Expected an unsigned decimal parameter.');
        }

        $digits = ltrim($decimal, '0');
        $limit = (string) PHP_INT_MAX;
        $length = strlen($digits);

        if ($length > strlen($limit) || ($length === strlen($limit) && strcmp($digits, $limit) > 0)) {
            throw new InvalidEnrollmentException('Decimal parameter exceeds the supported range.');
        }

        return (int) $digits;
    }
}
