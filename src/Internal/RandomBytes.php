<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use Random\RandomException;

/**
 * Isolate operating-system randomness at credential and challenge issuance.
 *
 * Profiles select the required byte count. A verifier always uses previously
 * issued material and an explicit moving factor, so it never needs this source.
 *
 * @internal
 */
final class RandomBytes
{
    /**
     * Obtain the complete requested sequence in a single call to the PHP runtime.
     *
     * Surface failure through the SDK's issuance exception. A partial result,
     * a fallback seed or retry with a different size would change the protocol.
     *
     * @param positive-int $length Byte count fixed by the issuing profile or protocol envelope.
     *
     * @return string Independent binary material of exactly the requested length.
     *
     * @throws CodeGenerationException If the operating system cannot supply secure random bytes.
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
