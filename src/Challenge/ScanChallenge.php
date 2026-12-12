<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Carry the exact operation that the user will review on the enrolled device.
 *
 * The challenge contains visible operation fields, a fresh nonce and an expiry. Preserve its original
 * bytes so later verification covers the same operation the user saw.
 */
final readonly class ScanChallenge extends SensitiveString
{
    /**
     * Wrap a fully validated request after the operation schema and size checks have passed.
     *
     * @internal Created by the Scan module.
     *
     * @param string $payload Complete ASCII request in the selected IEX-SIGN format.
     */
    public function __construct(#[\SensitiveParameter] string $payload)
    {
        parent::__construct($payload);
    }

    /**
     * Read the issued bytes for trusted application use or local QR rendering.
     *
     * @return string Original payload, including decimal precision, target, nonce and expiration time.
     */
    public function revealPayload(): string
    {
        return $this->contents();
    }
}
