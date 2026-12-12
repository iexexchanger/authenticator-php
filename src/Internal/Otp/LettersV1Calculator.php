<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Generate uppercase iEX letters-v1 codes using rejection sampling.
 *
 * Each candidate is derived from a distinct attempt number. The domain and the requested width are
 * authenticated along with the time step, so a longer code cannot be truncated to produce a shorter
 * one.
 *
 * @internal
 */
final class LettersV1Calculator
{
    private const string ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    private const int MAX_ATTEMPTS = 64;
    private const int ACCEPTED_BYTE_COUNT = 234;

    /**
     * Use bytes below 234 to select letters uniformly from nine complete sets of the alphabet.
     *
     * If the digest runs out of eligible bytes, discard the partial result and start again using the
     * next attempt number.
     *
     * @param SharedSecret $secret Validated 32-byte key for this registration.
     * @param int $step Non-negative interval index, measured in 30-second steps.
     * @param int $length Width specified by the credential, from six through eight letters.
     *
     * @return string Uppercase ASCII letters in device display order.
     *
     * @throws CodeGenerationException If none of the 64 protocol candidates supplies enough letters.
     */
    public static function calculate(#[\SensitiveParameter] SharedSecret $secret, int $step, int $length): string
    {
        $prefix = 'iex-otp-letters-v1' . pack('CJ', $length, $step);

        for ($attempt = 0; $attempt < self::MAX_ATTEMPTS; ++$attempt) {
            $message = $prefix . pack('N', $attempt);
            $digest = hash_hmac('sha256', $message, $secret->revealBytes(), true);
            $digestLength = strlen($digest);

            $candidate = '';

            for ($index = 0; $index < $digestLength; ++$index) {
                $byte = ord($digest[$index]);

                if ($byte >= self::ACCEPTED_BYTE_COUNT) {
                    continue;
                }

                $candidate .= self::ALPHABET[$byte % 26];

                if (strlen($candidate) === $length) {
                    return $candidate;
                }
            }
        }

        throw new CodeGenerationException('Letter code candidate limit reached.');
    }
}
