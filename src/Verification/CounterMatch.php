<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Internal\Verification\CounterMatcher;

/**
 * Describe the unique HOTP match and the position that follows it.
 *
 * A forward search can skip counters. For example, a search beginning at 3 that matches at 5 must
 * propose 6 for the next check. The caller owns the update.
 */
final readonly class CounterMatch
{
    public int $nextCounter;

    /**
     * Derive the next counter only after proving that the addition fits in a PHP integer.
     *
     * @param int $matchedCounter The actual counter that produced the submitted code.
     *
     * @throws InvalidCounterException If the position is negative.
     * @throws CounterExhaustedException If no subsequent position exists.
     */
    public function __construct(public int $matchedCounter)
    {
        CounterMatcher::assertConsumable($matchedCounter);
        $this->nextCounter = $matchedCounter + 1;
    }
}
