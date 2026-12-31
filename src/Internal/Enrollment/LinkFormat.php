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
 * Bind each supported URI authority to its profile vocabulary in both directions.
 *
 * Wire settings also define the equality test for profile-specific imports. A
 * key policy belongs to the host and an initial counter belongs to a particular
 * registration. Neither participates in comparing the reusable profile options.
 *
 * @internal
 */
enum LinkFormat: string
{
    case Totp = 'otpauth://totp';
    case Hotp = 'otpauth://hotp';
    case Mixed = 'iexauth://mixed-v1';
    case Letters = 'iexauth://letters-v1';
    case Ocra = 'iexauth://ocra-qn08';
    case Scan = 'iexauth://scan-v1';

    /**
     * Select the single canonical scheme and authority for an issuer profile.
     *
     * A direct mapping keeps Scan and OCRA distinguishable even when neither
     * contributes configurable options to the query string.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Trusted settings.
     *
     * @return self The exact identifier used for both URI output and protocol checks.
     */
    public static function forProfile(
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
    ): self {
        return match (true) {
            $profile instanceof TotpProfile => self::Totp,
            $profile instanceof HotpProfile => self::Hotp,
            $profile instanceof MixedCodeProfile => self::Mixed,
            $profile instanceof LetterCodeProfile => self::Letters,
            $profile === ChallengeProfile::OcraQn08 => self::Ocra,
            $profile === ChallengeProfile::ScanV1 => self::Scan,
        };
    }

    /**
     * Enumerate literal field names accepted before interpreting any value.
     *
     * A search hint is optional for every format. Scan carries the service
     * identifier in the path and cannot also carry a human-readable issuer.
     *
     * @return list<string> Allowed field names, also used to bound query splitting.
     */
    public function fields(): array
    {
        $additional = match ($this) {
            self::Totp => ['issuer', 'algorithm', 'digits', 'period'],
            self::Hotp => ['issuer', 'algorithm', 'digits', 'counter'],
            self::Mixed, self::Letters => ['issuer', 'digits'],
            self::Ocra => ['issuer'],
            self::Scan => [],
        };

        return ['secret', 'iex_domain', ...$additional];
    }

    /**
     * Apply wire defaults before checking a caller's optional local policy.
     *
     * The iEX TOTP preset and a standard profile may share their complete
     * public representation. Retaining the supplied profile in that case
     * preserves the host's stricter key policy during subsequent validation.
     *
     * @param array<string, string> $fields Decoded fields admitted by this format's schema.
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expected
     *        Settings selected by a credential resource, or null for generic inspection.
     *
     * @return TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile Validated effective policy.
     *
     * @throws InvalidEnrollmentException If the protocol or options conflict with the expected profile.
     * @throws InvalidProfileException If the declared width or period is outside the supported range.
     */
    public function resolve(
        #[\SensitiveParameter] array $fields,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expected,
    ): TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile {
        $declared = match ($this) {
            self::Totp => new TotpProfile(
                algorithm: self::algorithm($fields['algorithm'] ?? 'SHA1'),
                digits: LinkParameters::decimal($fields['digits'] ?? '6'),
                periodSeconds: LinkParameters::decimal($fields['period'] ?? '30'),
            ),
            self::Hotp => self::hotpProfile($fields),
            self::Mixed => new MixedCodeProfile(LinkParameters::decimal($fields['digits'] ?? '8')),
            self::Letters => new LetterCodeProfile(LinkParameters::decimal($fields['digits'] ?? '8')),
            self::Ocra => ChallengeProfile::OcraQn08,
            self::Scan => ChallengeProfile::ScanV1,
        };

        if ($expected === null) {
            return $declared;
        }

        if ($this !== self::forProfile($expected) || self::options($declared) !== self::options($expected)) {
            throw new InvalidEnrollmentException('The registration does not match the selected profile.');
        }

        return $expected;
    }

    /**
     * Project a validated profile onto its canonical, ordered query settings.
     *
     * Standard numeric credentials write all effective defaults. The two iEX
     * text profiles expose width only, and challenges are fully versioned by
     * their URI authority.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Effective profile.
     *
     * @return array<string, int|string> Public options without labels, credential material or counter state.
     */
    public static function options(
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
    ): array {
        return match (true) {
            $profile instanceof TotpProfile => [
                'algorithm' => strtoupper($profile->algorithm->value),
                'digits' => $profile->digits,
                'period' => $profile->periodSeconds,
            ],
            $profile instanceof HotpProfile => [
                'algorithm' => 'SHA1',
                'digits' => $profile->digits,
            ],
            $profile instanceof MixedCodeProfile, $profile instanceof LetterCodeProfile => [
                'digits' => $profile->length,
            ],
            $profile instanceof ChallengeProfile => [],
        };
    }

    /**
     * Accept HOTP links only with their fixed RFC 4226 digest.
     *
     * The initial counter is parsed separately as registration state. It must
     * never be captured by a reusable verifier or used as an implicit fallback.
     *
     * @param array<string, string> $fields Decoded HOTP parameters with the original key still present.
     *
     * @return HotpProfile Effective width, including the six-digit default.
     *
     * @throws InvalidEnrollmentException If the algorithm differs from SHA-1.
     * @throws InvalidProfileException If the requested width is unsupported.
     */
    private static function hotpProfile(#[\SensitiveParameter] array $fields): HotpProfile
    {
        if (self::algorithm($fields['algorithm'] ?? 'SHA1') !== HmacAlgorithm::Sha1) {
            throw new InvalidEnrollmentException('HOTP requires SHA-1.');
        }

        return new HotpProfile(LinkParameters::decimal($fields['digits'] ?? '6'));
    }

    /**
     * Resolve a case-insensitive OTP algorithm without accepting approximate spellings.
     *
     * An unknown digest must fail even if the application happens to have a
     * compatible default for the remaining settings.
     *
     * @param string $name Decoded algorithm field or the protocol's default name.
     *
     * @return HmacAlgorithm Supported digest used when reconstructing the numeric profile.
     *
     * @throws InvalidEnrollmentException If no supported digest has this name.
     */
    private static function algorithm(#[\SensitiveParameter] string $name): HmacAlgorithm
    {
        return HmacAlgorithm::tryFrom(strtolower($name))
            ?? throw new InvalidEnrollmentException('Unsupported OTP algorithm.');
    }
}
