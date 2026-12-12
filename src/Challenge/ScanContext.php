<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Internal\Challenge\ScanPayloadCodec;

/**
 * Fix the service and validity interval for issuing one or more related Scan challenges.
 *
 * The application captures time once for issuance. Verification must take a new time sample and use
 * the service identifier associated with the original enrollment.
 */
final readonly class ScanContext
{
    /**
     * Check the issuing service and the exclusive deadline before building an operation.
     *
     * @param string $serviceId Exact ASCII identifier encoded in the device registration.
     * @param int $unixSeconds Trusted Unix second at issuance.
     * @param int $expiresAt First invalid Unix second, between 1 and 120 seconds after issuance.
     *
     * @throws InvalidChallengeException If the identifier or the requested lifetime is invalid.
     */
    public function __construct(
        #[\SensitiveParameter] public string $serviceId,
        public int $unixSeconds,
        public int $expiresAt,
    ) {
        if (!ScanPayloadCodec::isIdentifier($serviceId)) {
            throw new InvalidChallengeException('Invalid Scan service identifier.');
        }

        if (!ScanPayloadCodec::isWithinLifetime($unixSeconds, $expiresAt)) {
            throw new InvalidChallengeException('Scan lifetime must be between 1 and 120 seconds.');
        }
    }
}
