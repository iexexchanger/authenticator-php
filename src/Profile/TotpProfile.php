<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Profile;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Internal\Otp\CodeWidth;

/**
 * Describe the immutable inputs that distinguish one TOTP credential policy from another.
 *
 * An ordinary TOTP URI can carry the same public parameters as the iEX preset. The additional key
 * length requirement is an explicit decision made by the trusted application.
 */
final readonly class TotpProfile
{
    private const HmacAlgorithm IEX_ALGORITHM = HmacAlgorithm::Sha256;
    private const int IEX_DIGITS = 8;
    private const int DEFAULT_PERIOD_SECONDS = 30;

    /**
     * Validate the issuer settings before a module can calculate or provision codes.
     *
     * The period is an unsigned 32-bit count of seconds on the device.
     * A stricter key rule is valid only for the exact iEX wire parameters.
     *
     * @param HmacAlgorithm $algorithm Digest used to authenticate each time step.
     * @param int $digits Decimal output width, including leading zeros.
     * @param int $periodSeconds Duration of each interval, measured from Unix epoch zero.
     * @param bool $requiresIexKey Enforce the fixed 32-byte key and the other iEX parameters.
     *
     * @throws InvalidProfileException If the settings are out of range or contradict the iEX preset.
     */
    public function __construct(
        public HmacAlgorithm $algorithm,
        public int $digits,
        public int $periodSeconds,
        public bool $requiresIexKey = false,
    ) {
        CodeWidth::assertSupported($digits);

        if ($periodSeconds < 1 || $periodSeconds > 4_294_967_295) {
            throw new InvalidProfileException('TOTP period is outside the supported range.');
        }

        if ($requiresIexKey && !$this->matchesIexParameters()) {
            throw new InvalidProfileException('Invalid iEX TOTP settings.');
        }
    }

    /**
     * Compare only the public parameters encoded in a registration link.
     *
     * The key length is checked separately. Matching these three values alone cannot
     * establish which service issued the credential.
     *
     * @return bool Whether the algorithm, width and period match the iEX preset.
     */
    public function matchesIexParameters(): bool
    {
        return $this->algorithm === self::IEX_ALGORITHM
            && $this->digits === self::IEX_DIGITS
            && $this->periodSeconds === self::DEFAULT_PERIOD_SECONDS;
    }

    /**
     * Select six decimal digits, SHA-1 and a 30-second step for compatible issuers.
     *
     * Fresh registrations use a 20-byte key. Imported credentials keep the original key
     * length within the standard import limits, including when it differs from 20 bytes.
     *
     * @return self An immutable profile suitable for both enrollment and later verification.
     */
    public static function compatible(): self
    {
        return new self(
            algorithm: HmacAlgorithm::Sha1,
            digits: 6,
            periodSeconds: self::DEFAULT_PERIOD_SECONDS,
        );
    }

    /**
     * Define the complete iEX enrollment policy in one place for issuance and strict import.
     *
     * Select this preset only for a credential originally issued with the iEX
     * key rule. The same SHA-256 settings also occur in ordinary TOTP links.
     *
     * @return self A 30-second SHA-256 profile with eight digits and an exact key length.
     */
    public static function iex(): self
    {
        return new self(
            algorithm: self::IEX_ALGORITHM,
            digits: self::IEX_DIGITS,
            periodSeconds: self::DEFAULT_PERIOD_SECONDS,
            requiresIexKey: true,
        );
    }

    /**
     * Size a new key for this profile before any Base32 encoding.
     *
     * Imported standard keys preserve their original length. The iEX preset
     * additionally enforces the issuance length when using an existing key.
     *
     * @return 20|32|64 Number of independent random bytes for the selected digest.
     */
    public function secretBytes(): int
    {
        return $this->algorithm->secretBytes();
    }
}
