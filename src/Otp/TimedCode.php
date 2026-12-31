<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Internal\RedactsSensitiveData;
use JsonSerializable;

/**
 * Describe a single device display interval using the caller's original time sample.
 *
 * Display the token from validFrom up to the second immediately before expiresAt.
 * At expiresAt, calculate a fresh value. For a 30-second profile, a sample at
 * second 59 belongs to step 1 and the next display starts at second 60.
 *
 * Verification has its own skew policy. These timestamps describe generation
 * only and carry no information about previous acceptance by a service.
 */
final readonly class TimedCode implements JsonSerializable
{
    use RedactsSensitiveData;

    /**
     * Keep the generated code and its half-open time interval together.
     *
     * The resource obtains all three numeric fields from the same calculation.
     * Code disclosure stays explicit even when a caller reads the timing fields.
     *
     * @internal Constructed by a time-based resource after checking the interval.
     *
     * @param OneTimeCode $code Display value protected from ordinary diagnostic output.
     * @param int $timeStep Zero-based interval number measured from the Unix epoch.
     * @param int $validFrom First Unix second belonging to the interval, inclusive.
     * @param int $expiresAt First Unix second of the following interval, exclusive.
     */
    public function __construct(
        #[\SensitiveParameter] public OneTimeCode $code,
        public int $timeStep,
        public int $validFrom,
        public int $expiresAt,
    ) {
    }
}
