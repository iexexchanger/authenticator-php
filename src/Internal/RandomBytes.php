<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use Random\RandomException;

/**
 * Obtain independent key material, recovery values and operation nonces from PHP's secure source.
 *
 * Randomness is confined to issuance. Repeating a calculation with the same inputs must remain
 * deterministic.
 *
 * @internal
 */
final class RandomBytes
{
    /**
     * Request the entire byte sequence in one operation and fail if the system cannot supply it.
     *
     * @param positive-int $length Number of random bytes required by the selected format.
     *
     * @return string Exactly the requested number of binary bytes.
     *
     * @throws CodeGenerationException If the system random source is unavailable.
     */
    public static function generate(int $length): string
    {
        try {
            return random_bytes($length);
        } catch (RandomException) {
            throw new CodeGenerationException('Secure random bytes are unavailable.');
        }
    }
}
