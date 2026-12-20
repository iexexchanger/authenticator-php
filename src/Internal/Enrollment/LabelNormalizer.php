<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use Normalizer;

/**
 * Normalize registration labels to the same Unicode form used by the mobile parser.
 *
 * The explicit character ranges match the device rules for control, bidirectional and
 * default-ignorable characters. The byte limit applies both before and after NFC normalization.
 *
 * @internal
 */
final class LabelNormalizer
{
    private const int MAX_BYTES = 192;

    private const string FORBIDDEN = '/[:\p{Cc}\x{00AD}\x{034F}\x{061C}\x{115F}-\x{1160}'
        . '\x{17B4}-\x{17B5}\x{180B}-\x{180F}\x{200B}-\x{200F}\x{2028}-\x{202E}'
        . '\x{2060}-\x{206F}\x{3164}\x{FE00}-\x{FE0F}\x{FEFF}\x{FFA0}\x{FFF0}-\x{FFFB}'
        . '\x{1BCA0}-\x{1BCA3}\x{1D173}-\x{1D17A}\x{E0000}-\x{E0FFF}]/u';

    /**
     * Keep search hints separate from the service identity and reject URLs and credentials.
     *
     * @param string $hostname DNS name in Unicode or ASCII, with no scheme, port or path.
     *
     * @return string Lowercase hostname suitable for the optional iex_domain field.
     *
     * @throws InvalidEnrollmentException If the input does not fit the device hostname grammar.
     */
    public static function searchDomain(#[\SensitiveParameter] string $hostname): string
    {
        if ($hostname === '' || strlen($hostname) > 4096 || preg_match('/[\p{Cc}\p{Z}]/u', $hostname) !== 0) {
            throw new InvalidEnrollmentException('Invalid search domain.');
        }

        $hostname = idn_to_ascii(
            $hostname,
            IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ,
            INTL_IDNA_VARIANT_UTS46,
        );

        if ($hostname === false || strlen($hostname) > 253 || !str_contains($hostname, '.')) {
            throw new InvalidEnrollmentException('Invalid search domain.');
        }

        $labels = explode('.', strtolower($hostname));

        foreach ($labels as $label) {
            if (preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $label) !== 1) {
                throw new InvalidEnrollmentException('Invalid search domain label.');
            }
        }

        $suffix = $labels[array_key_last($labels)];

        if (!str_starts_with($suffix, 'xn--') && preg_match('/\A[a-z]+\z/', $suffix) !== 1) {
            throw new InvalidEnrollmentException('Invalid search domain suffix.');
        }

        return implode('.', $labels);
    }

    /**
     * Validate the original label before removing surrounding spaces.
     *
     * The order matters because trimming a control character could otherwise conceal invalid input.
     * Preserve the case of visible text and all interior spaces.
     *
     * @param string $text A decoded issuer or account component without a structural colon.
     *
     * @return string A nonempty NFC label of at most 192 UTF-8 bytes.
     *
     * @throws InvalidEnrollmentException If the text is empty, ambiguous, malformed or exceeds the size limit.
     */
    public static function normalize(#[\SensitiveParameter] string $text): string
    {
        if (strlen($text) > EnrollmentFields::MAX_URI_BYTES || preg_match(self::FORBIDDEN, $text) !== 0) {
            throw new InvalidEnrollmentException('Invalid label characters.');
        }

        $trimmed = preg_replace('/\A\p{Zs}++|\p{Zs}++\z/u', '', $text);

        if ($trimmed === null || $trimmed === '' || strlen($trimmed) > self::MAX_BYTES) {
            throw new InvalidEnrollmentException('Invalid enrollment label length.');
        }

        $normalized = Normalizer::normalize($trimmed, Normalizer::FORM_C);

        if ($normalized === false || strlen($normalized) > self::MAX_BYTES) {
            throw new InvalidEnrollmentException('Invalid normalized enrollment label.');
        }

        return $normalized;
    }
}
