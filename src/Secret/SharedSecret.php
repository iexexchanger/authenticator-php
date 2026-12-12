<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Secret;

use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Represent the original symmetric key shared by an issuer and an authenticator.
 *
 * The object distinguishes key bytes from their Base32 representation. General import rules are
 * applied first. The selected protocol may impose a stricter length at the point of use.
 */
final readonly class SharedSecret extends SensitiveString
{
    /**
     * Accept a binary key only after checking its length in bytes.
     *
     * @internal Applications import existing credentials through SecretFactory.
     *
     * @param string $bytes Raw key material, including any zero bytes.
     *
     * @throws InvalidSecretException If the key contains fewer than 16 or more than 1,024 bytes.
     */
    public function __construct(#[\SensitiveParameter] string $bytes)
    {
        SecretLengthPolicy::validate(strlen($bytes));
        parent::__construct($bytes);
    }

    /**
     * Expose the binary key to an authorized cryptographic operation.
     *
     * The returned string is no longer protected by this object's diagnostic safeguards.
     *
     * @return string The original bytes without padding, truncation or character conversion.
     */
    public function revealBytes(): string
    {
        return $this->contents();
    }

    /**
     * Export the manual setup value that corresponds to this exact key.
     *
     * Displaying this value grants the same ability to generate responses as disclosing the original
     * bytes. Only show it in a trusted enrollment flow.
     *
     * @return string Uppercase RFC 4648 Base32 without trailing padding.
     */
    public function revealBase32(): string
    {
        return Base32Codec::encode($this->revealBytes());
    }
}
