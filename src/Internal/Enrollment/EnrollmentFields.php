<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Read the query fields permitted by each registration format.
 *
 * Parameter names are literal and case-sensitive. Splitting raw fields before decoding preserves plus
 * signs and prevents encoded delimiters from introducing additional parameters.
 *
 * @internal
 */
final class EnrollmentFields
{
    // Both input and canonical output must fit the maximum URI accepted by the device.
    public const int MAX_URI_BYTES = 8192;

    /**
     * Accept only literal field names defined by the selected enrollment format.
     *
     * @var array<string, list<string>>
     */
    private const array SCHEMAS = [
        'otpauth://totp' => ['secret', 'issuer', 'algorithm', 'digits', 'period'],
        'otpauth://hotp' => ['secret', 'issuer', 'algorithm', 'digits', 'counter'],
        'iexauth://mixed-v1' => ['secret', 'issuer', 'digits'],
        'iexauth://letters-v1' => ['secret', 'issuer', 'digits'],
        'iexauth://ocra-qn08' => ['secret', 'issuer'],
        'iexauth://scan-v1' => ['secret'],
    ];

    /**
     * Check field membership and uniqueness before interpreting the values.
     *
     * The first equals sign separates a name from its value. Additional equals signs may belong to
     * legal Base32 padding. Empty fields never request default values.
     *
     * @param string $kind Scheme and authority identifying the protocol.
     * @param string $query Raw query text following the first question mark.
     *
     * @return array<string, string> Once-decoded fields with a required secret entry.
     *
     * @throws InvalidEnrollmentException If the profile, field names, values or escaping are invalid.
     */
    public static function parse(string $kind, #[\SensitiveParameter] string $query): array
    {
        $allowed = self::SCHEMAS[$kind] ?? null;

        if ($allowed === null) {
            throw new InvalidEnrollmentException('Unsupported enrollment format.');
        }

        $allowed[] = 'iex_domain';
        $fieldCount = substr_count($query, '&') + 1;

        if ($fieldCount > count($allowed)) {
            throw new InvalidEnrollmentException('Too many fields for this registration format.');
        }

        $fields = [];

        foreach (explode('&', $query) as $pair) {
            $parts = explode('=', $pair, 2);

            if (count($parts) !== 2) {
                throw new InvalidEnrollmentException('Each enrollment field requires a value.');
            }

            [$name, $rawValue] = $parts;

            if (!in_array($name, $allowed, true)) {
                throw new InvalidEnrollmentException('Unexpected field for this registration format.');
            }

            if (isset($fields[$name])) {
                throw new InvalidEnrollmentException('Duplicate enrollment field.');
            }

            if ($rawValue === '') {
                throw new InvalidEnrollmentException('Empty enrollment field.');
            }

            $isTextWidth = $name === 'digits' && str_starts_with($kind, 'iexauth://');

            // The text protocols require a single literal byte. The profile checks its numeric range.
            if ($isTextWidth && strlen($rawValue) !== 1) {
                throw new InvalidEnrollmentException('The iEX code length must be a single digit.');
            }

            $fields[$name] = self::decode($rawValue);
        }

        if (!isset($fields['secret'])) {
            throw new InvalidEnrollmentException('Missing enrollment key.');
        }

        return $fields;
    }

    /**
     * Decode a single URI component after checking every percent escape.
     *
     * Use URI semantics so a literal plus sign remains part of an account label. A decoded percent
     * sign is ordinary data and must never trigger another decoding pass.
     *
     * @param string $component Raw path label or a single query value.
     *
     * @return string Decoded UTF-8 text with the original case preserved.
     *
     * @throws InvalidEnrollmentException If the component has invalid escapes or malformed UTF-8.
     */
    public static function decode(#[\SensitiveParameter] string $component): string
    {
        if (preg_match('/%(?![A-Fa-f0-9]{2})/', $component) !== 0) {
            throw new InvalidEnrollmentException('Invalid percent encoding.');
        }

        $value = rawurldecode($component);

        if (preg_match('//u', $value) !== 1) {
            throw new InvalidEnrollmentException('Invalid UTF-8 in enrollment.');
        }

        return $value;
    }

    /**
     * Select the profile from the protocol identifier and its validated field set.
     *
     * Standard OTP links may omit settings with defined defaults. The versioned iEX formats have fixed
     * algorithms and accept only their documented parameters.
     *
     * @param string $kind Scheme and authority of the current registration.
     * @param array<string, string> $fields Fields accepted by the format-specific schema.
     *
     * @return TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile
     *
     * @throws InvalidEnrollmentException If the algorithm or combination of fields is unsupported.
     * @throws InvalidProfileException If a width or period is outside its range.
     */
    public static function profile(
        string $kind,
        #[\SensitiveParameter] array $fields,
    ): TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile {
        if ($kind === 'iexauth://ocra-qn08') {
            return ChallengeProfile::OcraQn08;
        }

        if ($kind === 'iexauth://scan-v1') {
            return ChallengeProfile::ScanV1;
        }

        if ($kind === 'iexauth://mixed-v1' || $kind === 'iexauth://letters-v1') {
            $length = self::decimal($fields['digits'] ?? '8');

            if ($kind === 'iexauth://mixed-v1') {
                return new MixedCodeProfile($length);
            }

            return new LetterCodeProfile($length);
        }

        $algorithmName = strtolower($fields['algorithm'] ?? 'sha1');
        $algorithm = HmacAlgorithm::tryFrom($algorithmName);
        $digits = self::decimal($fields['digits'] ?? '6');

        if ($kind === 'otpauth://hotp' && $algorithm === HmacAlgorithm::Sha1) {
            return new HotpProfile($digits);
        }

        if ($kind === 'otpauth://totp' && $algorithm !== null) {
            $periodSeconds = self::decimal($fields['period'] ?? '30');

            return new TotpProfile(
                algorithm: $algorithm,
                digits: $digits,
                periodSeconds: $periodSeconds,
            );
        }

        throw new InvalidEnrollmentException('Unsupported OTP algorithm.');
    }

    /**
     * Convert an unsigned decimal parameter without relying on PHP's overflow conversion.
     *
     * Ignore leading zeroes only for the range comparison. Compare the significant digits with the
     * platform limit before casting so an oversized value cannot become PHP_INT_MAX.
     *
     * @param string $value Decoded decimal parameter from the setup link.
     *
     * @return int A non-negative integer that is exactly representable on this platform.
     *
     * @throws InvalidEnrollmentException If the input contains other characters or exceeds the integer range.
     */
    public static function decimal(#[\SensitiveParameter] string $value): int
    {
        if (preg_match('/\A[0-9]+\z/', $value) !== 1) {
            throw new InvalidEnrollmentException('Invalid decimal parameter.');
        }

        $digits = ltrim($value, '0');
        $limit = (string) PHP_INT_MAX;

        $length = strlen($digits);
        $limitLength = strlen($limit);

        if ($length > $limitLength) {
            throw new InvalidEnrollmentException('Decimal parameter exceeds the supported range.');
        }

        if ($length === $limitLength && strcmp($digits, $limit) > 0) {
            throw new InvalidEnrollmentException('Decimal parameter exceeds the supported range.');
        }

        return (int) $digits;
    }
}
