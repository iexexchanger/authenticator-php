<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Verification;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Internal\Otp\MovingFactorCode;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Collect the earliest and latest occurrence of a submitted code in one bounded search.
 *
 * These two positions suffice for both decisions. HOTP needs one unique match.
 * A timed verifier needs the most recent match and must reject the submission
 * when any occurrence falls at or before the application's accepted step.
 *
 * @internal
 */
final readonly class MatchingPositions
{
    /**
     * Store only position metadata after scanning a nonempty set of matches.
     *
     * @param int $first Earliest matching step or counter, including zero.
     * @param int $last Latest matching position, identical to the first for a unique match.
     */
    private function __construct(public int $first, public int $last)
    {
    }

    /**
     * Compare every eligible candidate in ascending order using exact byte equality.
     *
     * The resource validates its key, range and replay inputs before calling this method.
     * A wrong width can be rejected directly because it is a public profile parameter.
     * A match never shortens the search or changes the candidate schedule.
     *
     * @param MovingFactorCode $algorithm Candidate encoder bound to the trusted profile.
     * @param SharedSecret $secret Key for this credential only.
     * @param string $code Unmodified submitted bytes, including any leading zeros.
     * @param int $start First eligible position, clipped at zero.
     * @param int $end Final eligible position, strictly below PHP_INT_MAX.
     *
     * @return self|null Matching endpoints or null when no position matched.
     *
     * @throws CodeGenerationException If an eligible position cannot be calculated.
     */
    #[\NoDiscard]
    public static function search(
        MovingFactorCode $algorithm,
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $code,
        int $start,
        int $end,
    ): ?self {
        if (strlen($code) !== $algorithm->width) {
            return null;
        }

        $first = null;
        $last = null;

        for ($position = $start; $position <= $end; ++$position) {
            $candidate = $algorithm->calculate($secret, $position);

            if (hash_equals($candidate, $code)) {
                $first ??= $position;
                $last = $position;
            }
        }

        if ($first === null) {
            return null;
        }

        return new self($first, $last);
    }
}
