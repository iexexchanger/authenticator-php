<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Verification;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\CounterMatch;

/**
 * Resolve a HOTP resynchronization window without advancing any external state.
 *
 * The maximum integer is reserved as the exhaustion marker. A match must have exactly one possible
 * position and a representable successor.
 *
 * @internal
 */
final class CounterMatcher
{
    /**
     * Ensure that advancing a counter after acceptance is possible on the current platform.
     *
     * @param int $counter Candidate position before incrementing.
     *
     * @return void
     *
     * @throws InvalidCounterException If the position is negative.
     * @throws CounterExhaustedException If the position is already the exhaustion marker.
     */
    public static function assertConsumable(int $counter): void
    {
        if ($counter < 0) {
            throw new InvalidCounterException('The counter must be non-negative.');
        }

        if ($counter === PHP_INT_MAX) {
            throw new CounterExhaustedException('No further HOTP counter is available.');
        }
    }

    /**
     * Search the expected counter and every permitted forward position.
     *
     * A second matching counter makes the result ambiguous. Continue through the bounded window so the
     * number of calculations does not reveal which position matched.
     *
     * @param SharedSecret $secret Original HOTP key.
     * @param string $submittedCode Exact decimal text entered by the user.
     * @param int $digits Decimal width chosen at enrollment.
     * @param int $expectedCounter First position still available for acceptance.
     * @param int $lookAhead Number of additional positions to inspect.
     *
     * @return CounterMatch|null Unique match and successor, or null for no match or a collision.
     *
     * @throws InvalidProfileException If the look-ahead is outside 0–10.
     * @throws InvalidCounterException If the starting counter is negative.
     * @throws CounterExhaustedException If no further positions can be consumed.
     */
    #[\NoDiscard]
    public static function find(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $submittedCode,
        int $digits,
        int $expectedCounter,
        int $lookAhead,
    ): ?CounterMatch {
        self::assertConsumable($expectedCounter);

        if ($lookAhead < 0 || $lookAhead > 10) {
            throw new InvalidProfileException('HOTP look-ahead must be between 0 and 10.');
        }

        if (strlen($submittedCode) !== $digits) {
            return null;
        }

        // Leave one representable position for the successor returned to the caller.
        $remainingCounters = PHP_INT_MAX - 1 - $expectedCounter;
        $lastCounter = $expectedCounter + min($lookAhead, $remainingCounters);

        $matchedCounter = null;
        $ambiguous = false;

        for ($counter = $expectedCounter; $counter <= $lastCounter; ++$counter) {
            $expected = HmacOtpCalculator::forCounter(
                secret: $secret,
                counter: $counter,
                algorithm: HmacAlgorithm::Sha1,
                digits: $digits,
            );

            if (!hash_equals($expected, $submittedCode)) {
                continue;
            }

            if ($matchedCounter !== null) {
                $ambiguous = true;
            }

            $matchedCounter = $counter;
        }

        if ($ambiguous || $matchedCounter === null) {
            return null;
        }

        return new CounterMatch($matchedCounter);
    }
}
