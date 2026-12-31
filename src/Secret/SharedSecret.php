<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Keep the issuer's exact key behind separate binary and manual export operations.
 *
 * This object guarantees the general key length policy. The credential resource
 * applies its own algorithm and any stricter byte requirement at the point of
 * enrollment or verification.
 */
final readonly class SharedSecret extends SensitiveString
{
    /**
     * Check the binary import budget before retaining any key material.
     *
     * Both raw import and Base32 decoding converge on this constructor. The
     * stored value therefore never depends on padding or letter case.
     *
     * @internal Use the secrets resource to choose an explicit representation.
     *
     * @param string $bytes Decoded key octets, including any embedded zero bytes.
     *
     * @throws InvalidSecretException If the binary length is outside 16 through 1,024 bytes.
     */
    public function __construct(#[\SensitiveParameter] string $bytes)
    {
        SecretLengthPolicy::validate(strlen($bytes));

        parent::__construct($bytes);
    }

    /**
     * Supply the original key to an authorized local operation.
     *
     * Unwrapped bytes can include any character. Use binary-safe storage and
     * avoid logging the value or placing it in a text-only transport.
     *
     * @return string The complete binary key with no decoding, padding or truncation.
     */
    public function revealBytes(): string
    {
        return $this->contents();
    }

    /**
     * Produce the same manual setup key that appears in the canonical link.
     *
     * Anyone holding this representation can generate responses for the
     * credential. Restrict disclosure to the intended enrollment channel.
     *
     * @return string Uppercase RFC 4648 Base32 without padding or grouping characters.
     */
    public function revealBase32(): string
    {
        return Base32Codec::encode($this->contents());
    }
}
