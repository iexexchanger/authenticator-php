<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Restore credential material from the representation selected by the application.
 *
 * Manual setup text and binary keys can both look like plain ASCII. The two
 * explicit operations prevent a storage migration from silently changing a key.
 * A resource that issues credentials chooses its own key size separately.
 */
final readonly class Secrets
{
    /**
     * Recover the key printed alongside an enrollment QR code.
     *
     * Letter case and valid terminal padding are interchangeable. The input
     * must otherwise describe one canonical RFC 4648 value without separators.
     *
     * @param string $base32 Complete manual setup text, excluding any URI parameters.
     *
     * @return SharedSecret The original binary credential with diagnostic redaction.
     *
     * @throws InvalidSecretException If the input is malformed or decodes outside the key limits.
     */
    public function fromBase32(#[\SensitiveParameter] string $base32): SharedSecret
    {
        return Base32Codec::decodeKey($base32);
    }

    /**
     * Restore a credential from its original sequence of octets.
     *
     * Zero bytes and printable characters are preserved in position. The
     * selected verification resource checks its own profile before use.
     *
     * @param string $bytes Raw credential material containing between 16 and 1,024 bytes.
     *
     * @return SharedSecret A key whose explicit binary export equals the supplied bytes.
     *
     * @throws InvalidSecretException If the input exceeds the general binary import bounds.
     */
    public function fromBytes(#[\SensitiveParameter] string $bytes): SharedSecret
    {
        return new SharedSecret($bytes);
    }
}
