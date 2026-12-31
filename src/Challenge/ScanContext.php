<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Internal\Challenge\ScanRules;

/**
 * Bind issuance to a service and an explicit interval before selecting a Scan action.
 *
 * The host samples its clock once and chooses the first invalid Unix second. Several
 * requests may share an interval. Each receives an independent nonce, and every later
 * verification requires a new trusted time sample.
 */
final readonly class ScanContext
{
    /**
     * Check service identity and the permitted lifetime while both timestamps are available.
     *
     * Only the service and deadline travel in the message. The host can retain the original
     * issuance time to enforce any shorter local review policy.
     *
     * @param string $serviceId Exact service identifier associated with the enrolled device.
     * @param int $unixSeconds Non-negative Unix second when the request is created.
     * @param int $expiresAt Exclusive deadline one through 120 seconds after issuance.
     *
     * @throws InvalidChallengeException If the identifier, time or deadline is outside the protocol limits.
     */
    public function __construct(
        #[\SensitiveParameter] public string $serviceId,
        public int $unixSeconds,
        public int $expiresAt,
    ) {
        if (!ScanRules::isIdentifier($serviceId)) {
            throw new InvalidChallengeException('Invalid Scan service identifier.');
        }

        if (!ScanRules::isLive($unixSeconds, $expiresAt)) {
            throw new InvalidChallengeException('Scan lifetime must be between 1 and 120 seconds.');
        }
    }
}
