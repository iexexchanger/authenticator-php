<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use Normalizer;

/**
 * Apply the mobile account-label rules before deriving canonical identity.
 *
 * Label limits count UTF-8 bytes. The device excludes control characters,
 * direction overrides and specified invisible ranges from issuer and account
 * names. Preserve the explicit ranges across Unicode library revisions.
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
     * Trim only Unicode space separators and normalize a validated label to NFC.
     *
     * Validate the original text before trimming. Check both byte lengths
     * because canonical normalization can expand a combining sequence.
     *
     * @param string $text Decoded account name or issuer without an embedded colon.
     *
     * @return string Nonempty NFC text preserving visible case and interior spacing.
     *
     * @throws InvalidEnrollmentException If forbidden characters, invalid UTF-8 or length limits prevent use.
     */
    public static function normalize(#[\SensitiveParameter] string $text): string
    {
        if (strlen($text) > LinkCodec::MAX_BYTES || preg_match(self::FORBIDDEN, $text) !== 0) {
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
