<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Verification;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;

/**
 * Reserve a successor for every counter eligible for acceptance.
 *
 * A standalone HOTP calculation can use PHP_INT_MAX. Registering or
 * consuming a credential at that position would require a counter outside
 * the platform range. Enrollment, search and result construction share this rule.
 *
 * @internal
 */
final readonly class CounterRange
{
    private const int MAX_LOOK_AHEAD = 10;

    public int $last;

    /**
     * Define an inclusive resynchronization range starting at the expected counter.
     *
     * Clip the distance before adding it, including when the very next counter
     * is the exhaustion marker. The resulting range always contains its first position.
     *
     * @param int $first Next counter stored by the application for this credential.
     * @param int $lookAhead Number of extra positions to include, from zero to ten.
     *
     * @throws InvalidCounterException If the first position is negative.
     * @throws CounterExhaustedException If the application has no usable positions left.
     * @throws InvalidProfileException If the requested look-ahead is outside the allowed range.
     */
    public function __construct(public int $first, int $lookAhead)
    {
        self::assertConsumable($first);

        if ($lookAhead < 0 || $lookAhead > self::MAX_LOOK_AHEAD) {
            throw new InvalidProfileException('HOTP look-ahead must be between 0 and 10.');
        }

        $remaining = PHP_INT_MAX - 1 - $first;
        $this->last = $first + min($lookAhead, $remaining);
    }

    /**
     * Require a counter that can be incremented using signed 64-bit arithmetic.
     *
     * Call the same guard when issuing an initial counter and computing a
     * successor so no accepted position can leave the credential unrepresentable.
     *
     * @param int $counter Actual position to issue or consume, with zero as the first valid value.
     *
     * @return void An accepted counter can be advanced by exactly one.
     *
     * @throws InvalidCounterException If the position is below zero.
     * @throws CounterExhaustedException If incrementing it would exceed PHP_INT_MAX.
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
}
