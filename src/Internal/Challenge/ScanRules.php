<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

/**
 * Define the shared identity and time constraints used by Scan registrations and operations.
 *
 * Registration, issuance and verification must accept the same service alphabet. Deadlines
 * also have a single interpretation whether supplied as an integer or read from the wire.
 * None of these decisions requires a clock or an enrollment record.
 *
 * @internal
 */
final class ScanRules
{
    private const int MAX_IDENTIFIER_BYTES = 96;
    private const int MAX_LIFETIME_SECONDS = 120;

    /**
     * Check a service or destination exactly as the device will display it.
     *
     * Restrict the alphabet before joining operation fields. This excludes separators, spaces,
     * control characters and alternate Unicode spellings without modifying the input.
     *
     * @param string $identifier Service ID, recipient, account or destination from the operation.
     *
     * @return bool True for one through 96 permitted ASCII bytes.
     */
    public static function isIdentifier(#[\SensitiveParameter] string $identifier): bool
    {
        if ($identifier === '' || strlen($identifier) > self::MAX_IDENTIFIER_BYTES) {
            return false;
        }

        return preg_match('/\A[A-Za-z0-9._@-]+\z/', $identifier) === 1;
    }

    /**
     * Determine eligibility at a specific trusted Unix second without computing a future timestamp.
     *
     * An expiration is exclusive. Subtraction is safe once both timestamps are non-negative
     * and ordered, including when the deadline equals the largest representable integer.
     *
     * @param int $unixSeconds Host-supplied Unix second at issuance or comparison.
     * @param int $expiresAt First second at which the operation must be rejected.
     *
     * @return bool True when one through 120 whole seconds remain.
     */
    public static function isLive(int $unixSeconds, int $expiresAt): bool
    {
        if ($unixSeconds < 0 || $expiresAt <= $unixSeconds) {
            return false;
        }

        $remainingSeconds = $expiresAt - $unixSeconds;

        return $remainingSeconds <= self::MAX_LIFETIME_SECONDS;
    }

    /**
     * Read a canonical decimal deadline while preserving the bytes that the device approved.
     *
     * A PHP integer cast can saturate. Compare equal-length decimal strings lexically before
     * conversion so an out-of-range timestamp cannot masquerade as the final valid second.
     *
     * @param string $deadline Last field of the original Scan operation.
     * @param int $unixSeconds Trusted current Unix second for this verification attempt.
     *
     * @return bool Whether the exact field names a representable deadline within the allowed interval.
     */
    public static function acceptsDeadline(string $deadline, int $unixSeconds): bool
    {
        $largest = (string) PHP_INT_MAX;
        $digits = strlen($deadline);

        if ($digits > strlen($largest) || preg_match('/\A[1-9][0-9]*\z/', $deadline) !== 1) {
            return false;
        }

        if ($digits === strlen($largest) && strcmp($deadline, $largest) > 0) {
            return false;
        }

        return self::isLive($unixSeconds, (int) $deadline);
    }
}
