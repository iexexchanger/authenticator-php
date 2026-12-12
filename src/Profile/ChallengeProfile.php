<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

/**
 * Identify the versioned registration format for a challenge-response credential.
 *
 * The backed values are the exact iexauth URI authorities understood by the mobile client. Each format
 * fixes its own algorithm and key length.
 */
enum ChallengeProfile: string
{
    case OcraQn08 = 'ocra-qn08';
    case ScanV1 = 'scan-v1';

    /**
     * Return the key size shared by registration, import and response verification.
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
