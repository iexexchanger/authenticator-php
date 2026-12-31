<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Translate between raw setup links and fully validated registrations.
 *
 * Inspection and profile-specific import take the same route. The format
 * owns protocol parameters, enrollment owns cross-field validation, and this
 * codec owns only URI structure, lexical boundaries and canonical encoding.
 *
 * @internal
 */
final class LinkCodec
{
    public const int MAX_BYTES = 8192;

    /**
     * Parse one link without retaining any intermediate key or query string.
     *
     * Encoded path delimiters stay inside the label until the overall URI
     * structure is known. Invalid settings and credentials become a single
     * enrollment failure without retaining the original exception.
     *
     * @param string $uri Original link before normalization or decoding.
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expected
     *        Trusted credential policy, or null when inspecting an unknown registration.
     *
     * @return Enrollment Validated credential with a canonical setup link and any initial HOTP position.
     *
     * @throws InvalidEnrollmentException If the link exceeds its budget or does not describe a usable credential.
     */
    public static function read(
        #[\SensitiveParameter] string $uri,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expected = null,
    ): Enrollment {
        if (strlen($uri) > self::MAX_BYTES) {
            throw new InvalidEnrollmentException('Enrollment URI exceeds the size limit.');
        }

        $structure = '~\A([a-z]+://[a-z0-9-]+)/([^/?#]+)\?([^#\n]+)\z~';

        if (preg_match($structure, $uri, $parts) !== 1) {
            throw new InvalidEnrollmentException('Invalid enrollment URI structure.');
        }

        [, $authority, $path, $query] = $parts;
        $format = LinkFormat::tryFrom($authority)
            ?? throw new InvalidEnrollmentException('Unsupported enrollment format.');

        $fields = LinkParameters::read($format, $query);
        [$issuer, $label] = self::identity($path, $fields['issuer'] ?? null);
        $counter = isset($fields['counter']) ? LinkParameters::decimal($fields['counter']) : null;

        try {
            return new Enrollment(
                profile: $format->resolve($fields, $expected),
                secret: Base32Codec::decodeKey($fields['secret']),
                issuer: $issuer,
                label: $label,
                initialCounter: $counter,
                searchDomain: $fields['iex_domain'] ?? null,
            );
        } catch (InvalidProfileException|InvalidSecretException|InvalidCounterException|CounterExhaustedException) {
            throw new InvalidEnrollmentException('Invalid enrollment parameters or key.');
        }
    }

    /**
     * Emit a stable URI from the validated profile and registration state.
     *
     * The issuer prefix and query field must agree byte for byte. Encode each
     * label component separately so the literal colon is the only separator.
     * A zero counter is significant and remains present in the canonical link.
     *
     * @param Enrollment $registration Registration whose identity and settings have passed validation.
     *
     * @return EnrollmentUri Protected URI for an approved display or local renderer.
     *
     * @throws InvalidEnrollmentException If the label is missing or the canonical URI exceeds the import limit.
     */
    public static function write(#[\SensitiveParameter] Enrollment $registration): EnrollmentUri
    {
        $format = LinkFormat::forProfile($registration->profile);
        $label = $registration->accountName ?? $registration->serviceId
            ?? throw new InvalidEnrollmentException('Missing registration label.');

        $path = rawurlencode($label);
        $fields = ['secret' => $registration->secret->revealBase32()];

        if ($registration->issuer !== null) {
            $path = rawurlencode($registration->issuer) . ':' . $path;
            $fields['issuer'] = $registration->issuer;
        }

        $fields += LinkFormat::options($registration->profile);

        if ($registration->initialCounter !== null) {
            $fields['counter'] = $registration->initialCounter;
        }

        if ($registration->searchDomain !== null) {
            $fields['iex_domain'] = $registration->searchDomain;
        }

        $query = http_build_query($fields, '', '&', PHP_QUERY_RFC3986);
        $uri = $format->value . '/' . $path . '?' . $query;

        if (strlen($uri) > self::MAX_BYTES) {
            throw new InvalidEnrollmentException('Canonical enrollment URI exceeds the size limit.');
        }

        return new EnrollmentUri($uri);
    }

    /**
     * Reconcile a path prefix and an optional issuer query parameter.
     *
     * A colon can appear literally or as an escape. Equivalent Unicode
     * spellings are accepted after normalization, while conflicting names
     * invalidate the entire registration.
     *
     * @param string $path Original encoded path without a leading slash.
     * @param string|null $issuer Once-decoded issuer query field, if present.
     *
     * @return array{string|null, string} Resolved issuer and account name or exact service ID.
     *
     * @throws InvalidEnrollmentException If decoding fails or issuer declarations disagree.
     */
    private static function identity(
        #[\SensitiveParameter] string $path,
        #[\SensitiveParameter] ?string $issuer,
    ): array {
        $parts = explode(':', LinkParameters::decode($path), 2);

        if (count($parts) === 1) {
            return [$issuer, $parts[0]];
        }

        [$prefix, $account] = $parts;

        if ($issuer !== null && $prefix !== $issuer) {
            $prefix = LabelNormalizer::normalize($prefix);

            if ($prefix !== LabelNormalizer::normalize($issuer)) {
                throw new InvalidEnrollmentException('Issuer and account prefix disagree.');
            }
        }

        return [$prefix, $account];
    }
}
