<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;

/**
 * Import a pre-existing shared secret using an explicit representation.
 *
 * A string of printable ASCII characters can be a valid binary key. Callers select the input format so
 * the library never guesses whether a string needs decoding.
 */
final readonly class SecretFactory
{
    /**
     * Read a manual enrollment key using the RFC 4648 alphabet.
     *
     * The decoder accepts either letter case and valid terminal padding. Spaces, separators and
     * ambiguous unused bits cause the import to fail.
     *
     * @param string $base32 The complete encoded key, excluding any URI fields.
     *
     * @return SharedSecret The validated key in its original binary form.
     *
     * @throws InvalidSecretException If the representation or decoded length is invalid.
     */
    public function fromBase32(#[\SensitiveParameter] string $base32): SharedSecret
    {
        return new SharedSecret(Base32Codec::decode($base32));
    }

    /**
     * Import raw key material from an existing trusted credential.
     *
     * The input can contain any byte, including embedded NUL characters. No decoding or normalization
     * is performed.
     *
     * @param string $bytes Original binary key of 16 to 1,024 bytes.
     *
     * @return SharedSecret A protected representation of the same bytes.
     *
     * @throws InvalidSecretException If the byte length is outside the supported range.
     */
    public function fromBytes(#[\SensitiveParameter] string $bytes): SharedSecret
    {
        return new SharedSecret($bytes);
    }
}
