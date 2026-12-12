<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

use IEXExchanger\Authenticator\Challenge\AdminRole;
use IEXExchanger\Authenticator\Challenge\DestinationType;
use IEXExchanger\Authenticator\Challenge\RoleAction;
use IEXExchanger\Authenticator\Challenge\ScanChallenge;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Challenge\SecurityAction;
use IEXExchanger\Authenticator\Challenge\SecurityFeature;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Internal\RandomBytes;

/**
 * Apply the same IEX-SIGN grammar during issuance and verification.
 *
 * The wire format is an ordered sequence of eight ASCII fields. No URL decoding, locale-dependent
 * formatting or floating-point conversion takes place.
 *
 * @internal
 */
final class ScanPayloadCodec
{
    private const int MAX_BYTES = 384;

    /**
     * Check the identifier alphabet shared by Scan service IDs and operation targets.
     *
     * @param string $identifier Original value before any normalization.
     *
     * @return bool True for 1–96 ASCII letters, digits or the permitted punctuation marks.
     */
    public static function isIdentifier(#[\SensitiveParameter] string $identifier): bool
    {
        return preg_match('/\A[A-Za-z0-9._@-]{1,96}\z/', $identifier) === 1;
    }

    /**
     * Check the exclusive deadline using subtraction after establishing the ordering.
     *
     * This keeps the calculation within the signed integer range even near PHP_INT_MAX.
     *
     * @param int $unixSeconds Trusted Unix second for the current operation.
     * @param int $expiresAt Exclusive expiration timestamp carried by the request.
     *
     * @return bool True if the request has between one and 120 seconds left.
     */
    public static function isWithinLifetime(int $unixSeconds, int $expiresAt): bool
    {
        if ($unixSeconds < 0 || $expiresAt <= $unixSeconds) {
            return false;
        }

        return $expiresAt - $unixSeconds <= 120;
    }

    /**
     * Serialize a validated operation once and add an independent 128-bit nonce.
     *
     * The version follows the action. Every visible field must fit the device grammar in full,
     * including the original fractional precision of amounts.
     *
     * @param ScanContext $context Trusted service identifier and deadline.
     * @param string $action Wire action selected by the public operation factory.
     * @param string $value Exact amount or action-specific instruction.
     * @param string $unit Asset symbol or operation-specific enum value.
     * @param string $target Complete destination, user or service identifier.
     *
     * @return ScanChallenge The immutable request to retain for comparison and present to the device.
     *
     * @throws InvalidChallengeException If a field violates the action schema or exceeds the size limit.
     * @throws CodeGenerationException If the nonce cannot be generated.
     */
    public static function issue(
        #[\SensitiveParameter] ScanContext $context,
        string $action,
        #[\SensitiveParameter] string $value,
        string $unit,
        #[\SensitiveParameter] string $target,
    ): ScanChallenge {
        $version = $action === 'PAY' ? 'IEX-SIGN-1' : 'IEX-SIGN-2';

        if (!self::validAction($version, $action, $value, $unit, $target, $context->serviceId)) {
            throw new InvalidChallengeException('Invalid Scan operation fields.');
        }

        $payload = implode('|', [
            $version,
            $context->serviceId,
            $action,
            $value,
            $unit,
            $target,
            bin2hex(RandomBytes::generate(16)),
            (string) $context->expiresAt,
        ]);

        if (strlen($payload) > self::MAX_BYTES) {
            throw new InvalidChallengeException('Scan payload exceeds the size limit.');
        }

        return new ScanChallenge($payload);
    }

    /**
     * Check the original operation without rebuilding any of the bytes covered by HMAC.
     *
     * The caller supplies the service ID independently. The deadline must fit in a PHP integer before
     * the code checks the remaining lifetime.
     *
     * @param string $payload Original eight-field request.
     * @param string $expectedServiceId Service selected by the trusted application.
     * @param int $unixSeconds Current Unix second supplied by the application.
     *
     * @return bool Whether the payload is eligible for response comparison.
     */
    public static function accepts(
        #[\SensitiveParameter] string $payload,
        #[\SensitiveParameter] string $expectedServiceId,
        int $unixSeconds,
    ): bool {
        if (strlen($payload) > self::MAX_BYTES || substr_count($payload, '|') !== 7) {
            return false;
        }

        [$version, $service, $action, $value, $unit, $target, $nonce, $expiry] = explode('|', $payload);

        if ($service !== $expectedServiceId || !self::isIdentifier($service)) {
            return false;
        }

        if (preg_match('/\A[a-f0-9]{32}\z/', $nonce) !== 1) {
            return false;
        }

        if (!self::hasValidExpiry($expiry, $unixSeconds)) {
            return false;
        }

        return self::validAction($version, $action, $value, $unit, $target, $service);
    }

    /**
     * Validate the deadline in its original decimal form before converting it to Unix seconds.
     *
     * A leading zero would give the same integer a different authenticated representation.
     * Check the signed platform limit explicitly to avoid accepting a saturated integer.
     *
     * @param string $expiry Decimal text from the last field of the issued operation.
     * @param int $unixSeconds Current trusted time for verification.
     *
     * @return bool Whether the deadline is canonical, representable and still within its lifetime.
     */
    private static function hasValidExpiry(string $expiry, int $unixSeconds): bool
    {
        if (preg_match('/\A[1-9][0-9]{0,18}\z/', $expiry) !== 1) {
            return false;
        }

        $maximum = (string) PHP_INT_MAX;

        if (strlen($expiry) === strlen($maximum) && strcmp($expiry, $maximum) > 0) {
            return false;
        }

        return self::isWithinLifetime($unixSeconds, (int) $expiry);
    }

    /**
     * Enforce the combination of version, action, value, unit and target shown on the device.
     *
     * The SECURITY target must be the issuing service itself. An action from another version must
     * never inherit the rules of an earlier payment format.
     *
     * @param string $version Protocol discriminator from the issued payload.
     * @param string $action Operation requested by the service.
     * @param string $value Amount or instruction specific to the action.
     * @param string $unit Asset, destination category, feature or role.
     * @param string $target Identifier affected by the requested change.
     * @param string $serviceId Trusted service identifier for the registration.
     *
     * @return bool Whether all fields are valid for the selected operation.
     */
    private static function validAction(
        string $version,
        string $action,
        #[\SensitiveParameter] string $value,
        string $unit,
        #[\SensitiveParameter] string $target,
        #[\SensitiveParameter] string $serviceId,
    ): bool {
        if (!self::isIdentifier($target)) {
            return false;
        }

        if ($version === 'IEX-SIGN-1') {
            return $action === 'PAY' && self::validTransfer($value, $unit);
        }

        if ($version !== 'IEX-SIGN-2') {
            return false;
        }

        return match ($action) {
            'WITHDRAW' => self::validTransfer($value, $unit),
            'PAYOUT' => $value === 'SET' && DestinationType::tryFrom($unit) !== null,
            'SECURITY' => $target === $serviceId
                && SecurityAction::tryFrom($value) !== null
                && SecurityFeature::tryFrom($unit) !== null,
            'ADMIN' => RoleAction::tryFrom($value) !== null && AdminRole::tryFrom($unit) !== null,
            default => false,
        };
    }

    /**
     * Validate the asset and positive amount shared by the payment and withdrawal formats.
     *
     * The integer part has at most 18 digits. A decimal point requires 1–18 following digits.
     * Fractional trailing zeros are significant to the authenticated payload.
     *
     * @param string $amount Exact amount intended for display.
     * @param string $asset Uppercase symbol from the same operation.
     *
     * @return bool Whether both fields can be represented without rounding or case conversion.
     */
    private static function validTransfer(#[\SensitiveParameter] string $amount, string $asset): bool
    {
        if (preg_match('/\A[A-Z]{2,12}\z/', $asset) !== 1) {
            return false;
        }

        if (preg_match('/\A(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?\z/', $amount) !== 1) {
            return false;
        }

        return preg_match('/[1-9]/', $amount) === 1;
    }
}
