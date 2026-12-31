<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;

/**
 * Canonicalize the optional local search hint separately from account identity.
 *
 * A host name in a setup link grants no network or autofill permission. The
 * SDK performs no DNS queries and accepts neither URLs nor address literals.
 *
 * @internal
 */
final class SearchDomain
{
    private const int MAX_INPUT_BYTES = 4096;
    private const int MAX_ASCII_BYTES = 253;
    private const int IDNA_FLAGS = IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES
        | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ;

    /**
     * Convert Unicode labels to the ASCII form stored by the mobile client.
     *
     * Enforce the complete host budget after UTS #46 conversion. Each label
     * must fit a DNS component and the last one must be alphabetic or an
     * internationalized label validated by ICU.
     *
     * @param string $hostname Host name without a trailing dot, scheme, path, credentials or port.
     *
     * @return string Lowercase ASCII value for the iex_domain parameter.
     *
     * @throws InvalidEnrollmentException If conversion or any host name rule fails.
     */
    public static function normalize(#[\SensitiveParameter] string $hostname): string
    {
        if ($hostname === '' || strlen($hostname) > self::MAX_INPUT_BYTES) {
            throw new InvalidEnrollmentException('Invalid search domain length.');
        }

        if (preg_match('/[\p{Cc}\p{Z}]/u', $hostname) !== 0) {
            throw new InvalidEnrollmentException('Invalid search domain characters.');
        }

        $ascii = idn_to_ascii($hostname, self::IDNA_FLAGS, INTL_IDNA_VARIANT_UTS46);

        if ($ascii === false || strlen($ascii) > self::MAX_ASCII_BYTES || !str_contains($ascii, '.')) {
            throw new InvalidEnrollmentException('Invalid search domain.');
        }

        $domain = strtolower($ascii);
        $labels = explode('.', $domain);

        foreach ($labels as $label) {
            if (preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $label) !== 1) {
                throw new InvalidEnrollmentException('Invalid search domain label.');
            }
        }

        $suffix = $labels[array_key_last($labels)];

        if (!str_starts_with($suffix, 'xn--') && preg_match('/\A[a-z]+\z/', $suffix) !== 1) {
            throw new InvalidEnrollmentException('Invalid search domain suffix.');
        }

        return $domain;
    }
}
