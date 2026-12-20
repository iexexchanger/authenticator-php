<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Enrollment\EnrollmentFields;
use IEXExchanger\Authenticator\Internal\Enrollment\LabelNormalizer;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SecretFactory;

/**
 * Import standard and iEX enrollment links without performing network or account lookups.
 *
 * The parser validates the data encoded in the URI. The application must decide which issuer to trust
 * and whether to enforce the strict iEX profile before using a credential.
 */
final readonly class EnrollmentUriParser
{
    /**
     * Import a registration while preserving the issuer's exact public parameters.
     *
     * Generic imports honor the declared algorithm, width and moving factor. When an
     * application already knows its profile, the link must match that profile and its
     * key must satisfy the caller's length policy. Labels never choose a policy.
     *
     * @param string $uri Complete setup link, at most 8,192 bytes before decoding.
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expectedProfile
     *        Trusted settings to enforce, or null to accept any supported profile.
     *
     * @return Enrollment Original key, canonical setup URI and validated credential settings.
     *
     * @throws InvalidEnrollmentException If the link is malformed or violates the selected policy.
     */
    public function parse(
        #[\SensitiveParameter] string $uri,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expectedProfile = null,
    ): Enrollment {
        if (strlen($uri) > EnrollmentFields::MAX_URI_BYTES) {
            throw new InvalidEnrollmentException('Enrollment URI exceeds the size limit.');
        }

        if (str_contains($uri, '#')) {
            throw new InvalidEnrollmentException('Enrollment URIs cannot contain fragments.');
        }

        // Split before decoding so an encoded slash or question mark stays inside the label.
        $pattern = '~\A((?:otpauth|iexauth)://[a-z0-9-]+)/([^/?]+)\?(.+)\z~D';

        if (preg_match($pattern, $uri, $parts) !== 1) {
            throw new InvalidEnrollmentException('Invalid enrollment URI structure.');
        }

        [, $kind, $encodedLabel, $query] = $parts;
        $fields = EnrollmentFields::parse($kind, $query);
        [$issuer, $account] = $this->parseLabel($encodedLabel, $fields['issuer'] ?? null);

        try {
            $profile = EnrollmentFields::profile($kind, $fields);

            if ($expectedProfile !== null && !$this->matchesProfile($profile, $expectedProfile)) {
                throw new InvalidEnrollmentException('The registration does not match the selected profile.');
            }

            $counter = null;

            if (isset($fields['counter'])) {
                $counter = EnrollmentFields::decimal($fields['counter']);
            }

            $secretFactory = new SecretFactory();
            $secret = $secretFactory->fromBase32($fields['secret']);

            return new Enrollment(
                // A link describes wire settings only. The trusted profile also supplies the key policy.
                profile: $expectedProfile ?? $profile,
                secret: $secret,
                issuer: $issuer,
                label: $account,
                initialCounter: $counter,
                searchDomain: $fields['iex_domain'] ?? null,
            );
        } catch (
            InvalidProfileException
            | InvalidSecretException
            | InvalidCounterException
            | CounterExhaustedException
        ) {
            // Keep import failures in one public exception family without exposing key material.
            throw new InvalidEnrollmentException('Invalid enrollment parameters or key.');
        }
    }

    /**
     * Require the exact TOTP policy used for a trusted iEX enrollment.
     *
     * The expected settings are SHA-256, eight digits, a 30-second period and a 32-byte key. The
     * issuer text alone cannot trigger or relax this validation.
     *
     * @param string $uri Original registration link supplied to the trusted iEX enrollment flow.
     *
     * @return Enrollment A registration whose profile enforces the iEX key length.
     *
     * @throws InvalidEnrollmentException If parsing fails or the registration differs from the preset.
     */
    public function parseIexTotp(#[\SensitiveParameter] string $uri): Enrollment
    {
        return $this->parse($uri, TotpProfile::iex());
    }

    /**
     * Stage the entire list before returning any registration to the caller.
     *
     * Two entries with the same normalized issuer and account label are duplicates, even if they
     * contain different keys or use different credential profiles.
     *
     * @param list<string> $uris Between 1 and 64 URI strings with a combined size up to 256 KiB.
     *
     * @return list<Enrollment> All validated registrations in the original order.
     *
     * @throws InvalidEnrollmentException For a malformed list, a duplicate label or any invalid record.
     */
    public function parseBatch(#[\SensitiveParameter] array $uris): array
    {
        $this->validateBatch($uris);

        $seen = [];
        $enrollments = [];

        foreach ($uris as $uri) {
            $enrollment = $this->parse($uri);
            // Neither normalized component may contain a NUL byte, so different pairs cannot alias.
            $key = $enrollment->issuer . "\0" . ($enrollment->accountName ?? $enrollment->serviceId);

            if (isset($seen[$key])) {
                throw new InvalidEnrollmentException('Duplicate enrollment in batch.');
            }

            $seen[$key] = true;
            $enrollments[] = $enrollment;
        }

        return $enrollments;
    }

    /**
     * Compare only the settings that the device can recover from a setup link.
     *
     * The iEX key policy is absent from standard TOTP URIs. The enrollment constructor
     * enforces it after this comparison. The HOTP starting counter belongs to the
     * registration itself and must survive import unchanged.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $actual Parsed settings.
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $expected Trusted settings.
     *
     * @return bool True when the protocol and all encoded options agree.
     */
    private function matchesProfile(
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $actual,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $expected,
    ): bool {
        if ($actual instanceof TotpProfile) {
            return $expected instanceof TotpProfile
                && $actual->algorithm === $expected->algorithm
                && $actual->digits === $expected->digits
                && $actual->periodSeconds === $expected->periodSeconds;
        }

        if ($actual instanceof HotpProfile) {
            return $expected instanceof HotpProfile && $actual->digits === $expected->digits;
        }

        if ($actual instanceof MixedCodeProfile) {
            return $expected instanceof MixedCodeProfile && $actual->length === $expected->length;
        }

        if ($actual instanceof LetterCodeProfile) {
            return $expected instanceof LetterCodeProfile && $actual->length === $expected->length;
        }

        return $actual === $expected;
    }

    /**
     * Resolve the optional issuer carried in the label and in the query string.
     *
     * A percent-encoded colon can serve as the issuer separator. Enrollment normalizes
     * the resolved issuer and account. Only distinct spellings require comparison here.
     *
     * @param string $encodedLabel The raw path segment from the registration URI.
     * @param string|null $queryIssuer The once-decoded issuer parameter, when present.
     *
     * @return array{string|null, string} Resolved issuer and the remaining account or service label.
     *
     * @throws InvalidEnrollmentException If the two issuer declarations disagree or a label is invalid.
     */
    private function parseLabel(
        #[\SensitiveParameter] string $encodedLabel,
        #[\SensitiveParameter] ?string $queryIssuer,
    ): array {
        $label = EnrollmentFields::decode($encodedLabel);
        $separator = strpos($label, ':');

        if ($separator === false) {
            return [$queryIssuer, $label];
        }

        $prefix = substr($label, 0, $separator);
        $account = substr($label, $separator + 1);

        if ($queryIssuer === null || $prefix === $queryIssuer) {
            return [$prefix, $account];
        }

        // Two byte sequences can describe the same issuer, for example a decomposed accent.
        $normalizedPrefix = LabelNormalizer::normalize($prefix);
        $normalizedIssuer = LabelNormalizer::normalize($queryIssuer);

        if ($normalizedPrefix !== $normalizedIssuer) {
            throw new InvalidEnrollmentException('Issuer and account prefix disagree.');
        }

        return [$normalizedPrefix, $account];
    }

    /**
     * Check the array shape and aggregate input budget before decoding the first record.
     *
     * PHP enforces the array parameter type at runtime but does not enforce the element types declared
     * in PHPDoc. Validate every member before passing it to the single-link parser.
     *
     * @param array<array-key, mixed> $uris Unchecked values received at the public array boundary.
     *
     * @return void
     *
     * @throws InvalidEnrollmentException If the keys, item types, count or byte budget are invalid.
     */
    private function validateBatch(#[\SensitiveParameter] array $uris): void
    {
        if ($uris === [] || count($uris) > 64 || !array_is_list($uris)) {
            throw new InvalidEnrollmentException('Expected a list of 1 to 64 enrollment URIs.');
        }

        $remaining = 256 * 1024;

        foreach ($uris as $uri) {
            if (!is_string($uri)) {
                throw new InvalidEnrollmentException('Each registration must be a URI string.');
            }

            $byteLength = strlen($uri);

            if ($byteLength > EnrollmentFields::MAX_URI_BYTES || $byteLength > $remaining) {
                throw new InvalidEnrollmentException('Enrollment URI or batch exceeds the size limit.');
            }

            $remaining -= $byteLength;
        }
    }
}
