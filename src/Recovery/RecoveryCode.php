<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Recovery;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Protect one emergency credential between batch issuance and display.
 *
 * The value is independent of any time step or device counter. The application
 * associates a protected verification record with the intended account and
 * consumes it exactly once when granting recovery.
 */
final readonly class RecoveryCode extends SensitiveString
{
    /**
     * Retain the original transport spelling of one randomly issued value.
     *
     * The recovery resource supplies a fixed number of random bits and handles
     * Base32 encoding before constructing this diagnostic wrapper.
     *
     * @internal Issued as part of the recovery resource's bounded batch.
     *
     * @param string $code Uppercase unpadded Base32 representation of 128 random bits.
     */
    public function __construct(#[\SensitiveParameter] string $code)
    {
        parent::__construct($code);
    }

    /**
     * Display the complete code in an authenticated recovery setup flow.
     *
     * The host must protect the returned string and decide when the previous
     * batch becomes invalid. Reading the code has no redemption side effects.
     *
     * @return string The 26-character credential without separators or whitespace.
     */
    public function reveal(): string
    {
        return $this->contents();
    }
}
