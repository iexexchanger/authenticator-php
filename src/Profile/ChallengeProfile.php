<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

/**
 * Identify the versioned registration format for a challenge-response credential.
 *
 * The device recognizes each suite by the exact authority in the setup link.
 * The selected suite fixes both the issuer's key size and the kind of input
 * needed for a response. Questions and request bytes belong to the host.
 */
enum ChallengeProfile: string
{
    case OcraQn08 = 'ocra-qn08';
    case ScanV1 = 'scan-v1';

    /**
     * Return the key size shared by registration, import and response verification.
     *
     * Using the same policy for both paths prevents a locally imported key
     * from being accepted at setup and rejected only at the first approval.
     *
     * @return 20|32 Twenty bytes for OCRA QN08 or thirty-two bytes for iEX Scan.
     */
    public function secretBytes(): int
    {
        return match ($this) {
            self::OcraQn08 => 20,
            self::ScanV1 => 32,
        };
    }
}
