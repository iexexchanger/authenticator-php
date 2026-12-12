<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Generate iEX mixed-v1 codes from the device's 32-character alphabet.
 *
 * Every accepted candidate must contain a digit and a letter. The alphabet excludes ambiguous glyphs.
 * Its order and the domain prefix are part of the wire protocol.
 *
 * @internal
 */
final class MixedV1Calculator
{
    private const string ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    private const int FIRST_DIGIT_INDEX = 24;
    private const int MAX_ATTEMPTS = 64;

    /**
     * Read consecutive five-bit groups starting at the most significant bit of the digest.
     *
     * Reject an entire candidate if it lacks either character class. Changing one character after
     * generation would break agreement with the device.
     *
     * @param SharedSecret $secret Validated 32-byte key for the mixed-v1 registration.
     * @param int $step Non-negative interval index, measured in 30-second steps.
     * @param int $length Number of symbols selected at enrollment.
     *
     * @return string A code containing at least one letter and one digit.
     *
     * @throws CodeGenerationException If the 64 permitted candidates all fail the alphabet rule.
     */
    public static function calculate(#[\SensitiveParameter] SharedSecret $secret, int $step, int $length): string
    {
        $prefix = 'iex-otp-mixed-v1' . pack('CJ', $length, $step);

        for ($attempt = 0; $attempt < self::MAX_ATTEMPTS; ++$attempt) {
            $message = $prefix . pack('N', $attempt);
            $digest = hash_hmac('sha256', $message, $secret->revealBytes(), true);

            $candidate = '';
            $hasLetter = false;
            $hasDigit = false;

            for ($position = 0; $position < $length; ++$position) {
                $bitOffset = $position * 5;
                $byteOffset = intdiv($bitOffset, 8);
                // Read two adjacent bytes when the five-bit group crosses a byte boundary.
                // Align the group with the low end of the 16-bit pair before applying the mask.
                $bitsBeforeGroup = $bitOffset % 8;
                $shift = 16 - 5 - $bitsBeforeGroup;
                $pair = (ord($digest[$byteOffset]) << 8) | ord($digest[$byteOffset + 1]);
                $index = ($pair >> $shift) & 31;
                $candidate .= self::ALPHABET[$index];

                if ($index < self::FIRST_DIGIT_INDEX) {
                    $hasLetter = true;
                } else {
                    $hasDigit = true;
                }
            }

            if ($hasLetter && $hasDigit) {
                return $candidate;
            }
        }

        throw new CodeGenerationException('Mixed code candidate limit reached.');
    }
}
