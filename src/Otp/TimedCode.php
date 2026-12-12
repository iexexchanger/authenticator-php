<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Internal\RedactsSensitiveData;
use JsonSerializable;

/**
 * Keep a time-based code and its validity interval in a single immutable snapshot.
 *
 * A caller can display a countdown using the same time sample that selected the code. At the exact
 * expiration second a new calculation is required.
 */
final readonly class TimedCode implements JsonSerializable
{
    use RedactsSensitiveData;

    /**
     * Capture the code and interval calculated from one trusted Unix timestamp.
     *
     * @param OneTimeCode $code A sensitive, fixed-width value ready for explicit disclosure.
     * @param int $timeStep Absolute interval index counted from Unix epoch zero.
     * @param int $validFrom First valid Unix second, inclusive.
     * @param int $expiresAt First Unix second belonging to the next interval, exclusive.
     */
    public function __construct(
        #[\SensitiveParameter] public OneTimeCode $code,
        public int $timeStep,
        public int $validFrom,
        public int $expiresAt,
    ) {
    }
}
