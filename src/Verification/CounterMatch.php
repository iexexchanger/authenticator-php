<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Verification;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Internal\Verification\CounterRange;

/**
 * Describe a unique HOTP match and the proposed next position for this device.
 *
 * A search beginning at 3 can match at 5. In that case the application must
 * advance directly from 3 to 6. Perform the update only if the stored counter
 * still equals the original expectation and grant access only if it succeeds.
 *
 * @see CounterBasedCodeVerifier::verify()
 */
final readonly class CounterMatch
{
    /**
     * The first position after the actual match. A value of PHP_INT_MAX means
     * the last usable counter was consumed and the credential needs replacement.
     */
    public int $nextCounter;

    /**
     * Derive the successor from the matching counter so the values cannot disagree.
     *
     * The verifier has already checked uniqueness. This constructor enforces
     * the arithmetic boundary independently and never updates caller storage.
     *
     * @internal Returned by the HOTP verifier after completing the whole search.
     *
     * @param int $matchedCounter Actual position that generated the submitted decimal string.
     *
     * @throws InvalidCounterException If the position precedes zero.
     * @throws CounterExhaustedException If the next counter cannot be represented.
     */
    public function __construct(public int $matchedCounter)
    {
        CounterRange::assertConsumable($matchedCounter);
        $this->nextCounter = $matchedCounter + 1;
    }
}
