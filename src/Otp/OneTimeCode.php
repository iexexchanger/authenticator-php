<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Carry the exact device output until a trusted caller needs to display it.
 *
 * Numeric tokens may start with zeros. Text tokens have a specific case and
 * alphabet. Keeping them behind an explicit disclosure method avoids numeric
 * conversion and keeps ordinary JSON and debug output free of usable codes.
 *
 * Generation alone tells the caller nothing about possession. For a sign-in,
 * pass the text received from the user to the credential's verifier.
 */
final readonly class OneTimeCode extends SensitiveString
{
    /**
     * Preserve the encoder's complete output without parsing it a second time.
     *
     * The encoder is responsible for the profile's alphabet and width. Wrapping
     * an arbitrary string provides no assurance that a device generated it.
     *
     * @internal Constructed by the configured OTP resource.
     *
     * @param string $code Exact ASCII token with all original characters intact.
     */
    public function __construct(#[\SensitiveParameter] string $code)
    {
        parent::__construct($code);
    }

    /**
     * Read the token for a trusted display or an interoperability check.
     *
     * The returned string is ordinary PHP data. The wrapper's redaction rules
     * cannot protect copies subsequently placed in logs, exceptions or storage.
     *
     * @return string Original fixed-width value, including any leading zero.
     */
    public function reveal(): string
    {
        return $this->contents();
    }
}
