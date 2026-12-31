<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

/**
 * Couple each iEX text protocol's authenticated domain to its symbol selection rule.
 *
 * The backing strings are part of the device protocol. Changing their spelling,
 * the alphabet order or the acceptance rules would change already enrolled codes.
 *
 * @internal
 */
enum TextFormat: string
{
    case MixedV1 = 'iex-otp-mixed-v1';
    case LettersV1 = 'iex-otp-letters-v1';

    private const string MIXED_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    private const string LETTER_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    /**
     * Render one authenticated candidate, rejecting the entire block when it cannot be used.
     *
     * A rejected block consumes one attempt. Only the calculator can request another
     * digest, so neither format can silently continue from a partial result.
     *
     * @param string $digest Binary SHA-256 HMAC for a single attempt.
     * @param int $width Enrolled number of ASCII symbols.
     *
     * @return string|null Device text or null when the protocol requires another attempt.
     */
    public function candidate(#[\SensitiveParameter] string $digest, int $width): ?string
    {
        return match ($this) {
            self::MixedV1 => self::mixed($digest, $width),
            self::LettersV1 => self::letters($digest, $width),
        };
    }

    /**
     * Consume consecutive five-bit groups, most significant bits first.
     *
     * The widest profile uses exactly forty bits. Accumulating the first five
     * bytes into one 64-bit integer keeps groups crossing a byte boundary intact.
     * Positions 0–23 select a letter and 24–31 select a digit.
     *
     * @param string $digest Raw digest containing all five bytes.
     * @param int $width Number of groups to read, from six to eight.
     *
     * @return string|null A complete mixed code, or null if either character class is absent.
     */
    private static function mixed(#[\SensitiveParameter] string $digest, int $width): ?string
    {
        $prefix = 0;

        for ($index = 0; $index < 5; ++$index) {
            $prefix = ($prefix << 8) | ord($digest[$index]);
        }

        $code = '';
        $digits = 0;

        for ($symbol = 0; $symbol < $width; ++$symbol) {
            $shift = 40 - 5 * ($symbol + 1);
            $alphabetIndex = ($prefix >> $shift) & 0x1f;
            $code .= self::MIXED_ALPHABET[$alphabetIndex];

            if ($alphabetIndex >= 24) {
                ++$digits;
            }
        }

        if ($digits === 0 || $digits === $width) {
            return null;
        }

        return $code;
    }

    /**
     * Accept only bytes that cover nine complete copies of the alphabet.
     *
     * The last 22 possible byte values would favor the first letters if reduced
     * modulo 26. Skip those values and stop as soon as the requested width is met.
     *
     * @param string $digest Raw digest for this attempt, read from left to right.
     * @param int $width Exact number of letters expected by the device.
     *
     * @return string|null Uppercase letters or null when too few bytes were eligible.
     */
    private static function letters(#[\SensitiveParameter] string $digest, int $width): ?string
    {
        $code = '';
        $digestLength = strlen($digest);

        for ($index = 0; $index < $digestLength; ++$index) {
            $byte = ord($digest[$index]);

            if ($byte >= 234) {
                continue;
            }

            $code .= self::LETTER_ALPHABET[$byte % 26];

            if (strlen($code) === $width) {
                return $code;
            }
        }

        return null;
    }
}
