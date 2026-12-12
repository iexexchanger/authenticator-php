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
