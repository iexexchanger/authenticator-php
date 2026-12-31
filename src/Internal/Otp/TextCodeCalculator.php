<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Produce versioned iEX text codes from an authenticated time step and retry number.
 *
 * Both alphabets use the same binary envelope and candidate budget. TextFormat
 * supplies the domain and decides whether a digest yields a complete code.
 *
 * @internal
 */
final readonly class TextCodeCalculator implements MovingFactorCode
{
    public const int PERIOD_SECONDS = 30;
    private const int ATTEMPT_LIMIT = 64;

    /**
     * Select the protocol before a key or a submitted code enters the calculation.
     *
     * Both settings are authenticated as part of the binary message. An input
     * string cannot choose another domain or shorten the enrolled width.
     *
     * @param TextFormat $format Exact version provisioned on the device.
     * @param int $width Validated symbol count, authenticated in every attempt.
     */
    public function __construct(private TextFormat $format, public int $width)
    {
    }

    /**
     * Return the first protocol-valid candidate for an absolute time step.
     *
     * The domain is followed by one width byte, an eight-byte step and a
     * four-byte attempt number, all in network order. Starting the attempt at
     * zero on each call makes issuance and verification reproducible.
     *
     * @param SharedSecret $secret Validated 32-byte credential for this format.
     * @param int $position Whole steps of 30 seconds since the Unix epoch.
     *
     * @return string An exact-width mixed or uppercase code.
     *
     * @throws InvalidCounterException If the step precedes the epoch.
     * @throws CodeGenerationException If every allowed attempt was rejected.
     */
    public function calculate(#[\SensitiveParameter] SharedSecret $secret, int $position): string
    {
        if ($position < 0) {
            throw new InvalidCounterException('The time step must be non-negative.');
        }

        $prefix = $this->format->value . pack('CJ', $this->width, $position);

        for ($attempt = 0; $attempt < self::ATTEMPT_LIMIT; ++$attempt) {
            $message = $prefix . pack('N', $attempt);
            $digest = hash_hmac('sha256', $message, $secret->revealBytes(), binary: true);
            $code = $this->format->candidate($digest, $this->width);

            if ($code !== null) {
                return $code;
            }
        }

        throw new CodeGenerationException('Text code candidate limit reached.');
    }
}
