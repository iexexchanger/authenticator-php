<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Keep the issued operation together through display and storage.
 *
 * The original bytes are the only stable representation of the amount, target, nonce and
 * deadline approved on a device. Diagnostic output hides those fields. A trusted renderer
 * or the issuing application can explicitly retrieve the complete payload.
 */
final readonly class ScanChallenge extends SensitiveString
{
    /**
     * Retain the result of the Scan resource's validation and framing in a protected value.
     *
     * Wrapping unrelated text cannot establish the identity of its issuer. Verification
     * always checks the service, operation grammar and lifetime again.
     *
     * @internal Created during issuance by the Scan resource.
     *
     * @param string $payload Complete IEX-SIGN message, including the original operation nonce.
     */
    public function __construct(#[\SensitiveParameter] string $payload)
    {
        parent::__construct($payload);
    }

    /**
     * Obtain the exact bytes needed for local display or the host's pending record.
     *
     * A disclosed copy contains transaction details. Keep it out of diagnostics and
     * retain it only with the pending operation for the intended enrollment.
     *
     * @return string The original message without escaping or transport encoding.
     */
    public function revealPayload(): string
    {
        return $this->contents();
    }
}
