<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Carry a complete registration link between the enrollment module and a trusted renderer.
 *
 * A setup link contains the shared key. Anyone who obtains a copy can enroll another device with the
 * same credential.
 */
final readonly class EnrollmentUri extends SensitiveString
{
    /**
     * Store the URI in the exact form produced by the canonical encoder.
     *
     * @internal Import untrusted links through EnrollmentUriParser.
     *
     * @param string $uri Encoded otpauth or iexauth registration link or encrypted setup payload.
     */
    public function __construct(#[\SensitiveParameter] string $uri)
    {
        parent::__construct($uri);
    }

    /**
     * Export a setup link for a client that accepts registration data directly.
     *
     * @return string The entire link, including the secret. It must never be sent to an external QR service.
     */
    public function reveal(): string
    {
        return $this->contents();
    }
}
