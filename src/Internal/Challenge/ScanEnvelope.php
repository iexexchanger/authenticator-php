<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

use IEXExchanger\Authenticator\Challenge\ScanChallenge;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Internal\RandomBytes;

/**
 * Frame a Scan operation for display or select its unchanged bytes for comparison.
 *
 * The eight positional fields carry an explicit protocol discriminator and a fresh nonce.
 * Operation-specific semantics belong to ScanOperation. This layer checks framing, service,
 * deadline and nonce without knowing how a response is calculated.
 *
 * @internal
 */
final class ScanEnvelope
{
    private const int MAX_BYTES = 384;
    private const int FIELD_COUNT = 8;
    private const int NONCE_BYTES = 16;

    /**
     * Assemble the exact message that the host must retain for this pending operation.
     *
     * Only issuance draws randomness. Reusing a ScanContext never reuses a nonce, even for
     * two requests with identical visible fields. Keep the returned payload with its owner.
     *
     * @param ScanContext $context Validated service and exclusive expiration time.
     * @param ScanOperation $operation Device action selected by the caller's typed method.
     * @param string $instruction Decimal amount or verb, without normalization.
     * @param string $unit Symbol or category understood by the selected operation.
     * @param string $target Exact destination, service or user shown on the device.
     *
     * @return ScanChallenge One complete request ready for local display.
     *
     * @throws InvalidChallengeException If the operation cannot be represented in full.
     * @throws CodeGenerationException If the operating system cannot supply a fresh nonce.
     */
    public static function issue(
        #[\SensitiveParameter] ScanContext $context,
        ScanOperation $operation,
        #[\SensitiveParameter] string $instruction,
        #[\SensitiveParameter] string $unit,
        #[\SensitiveParameter] string $target,
    ): ScanChallenge {
        if (!$operation->accepts($instruction, $unit, $target, $context->serviceId)) {
            throw new InvalidChallengeException('The operation fields do not match the selected Scan action.');
        }

        $nonce = bin2hex(RandomBytes::generate(self::NONCE_BYTES));
        $payload = implode('|', [
            $operation->version(),
            $context->serviceId,
            $operation->value,
            $instruction,
            $unit,
            $target,
            $nonce,
            (string) $context->expiresAt,
        ]);

        if (strlen($payload) > self::MAX_BYTES) {
            throw new InvalidChallengeException('The complete Scan request exceeds the device limit.');
        }

        return new ScanChallenge($payload);
    }

    /**
     * Select the original authenticated message if every field is eligible for review.
     *
     * The host supplies the expected service independently of the payload. Splitting the
     * message is only for validation. Returning the original string keeps every delimiter,
     * decimal digit and nonce byte intact for the response calculation.
     *
     * @param string $payload Exact bytes retained with the pending operation.
     * @param string $expectedServiceId Service chosen from the enrolled device's trusted record.
     * @param int $unixSeconds Current Unix second from the host, sampled for this comparison.
     *
     * @return string|null Original message, or null when framing, identity, fields or lifetime are invalid.
     */
    public static function message(
        #[\SensitiveParameter] string $payload,
        #[\SensitiveParameter] string $expectedServiceId,
        int $unixSeconds,
    ): ?string {
        if (strlen($payload) > self::MAX_BYTES) {
            return null;
        }

        $fields = explode('|', $payload, self::FIELD_COUNT + 1);

        if (count($fields) !== self::FIELD_COUNT) {
            return null;
        }

        [$version, $serviceId, $action, $instruction, $unit, $target, $nonce, $deadline] = $fields;

        if ($serviceId !== $expectedServiceId || !ScanRules::isIdentifier($serviceId)) {
            return null;
        }

        $operation = ScanOperation::tryFrom($action);

        if ($operation === null || $operation->version() !== $version) {
            return null;
        }

        if (!$operation->accepts($instruction, $unit, $target, $serviceId)) {
            return null;
        }

        if (strlen($nonce) !== 2 * self::NONCE_BYTES || preg_match('/\A[a-f0-9]+\z/', $nonce) !== 1) {
            return null;
        }

        if (!ScanRules::acceptsDeadline($deadline, $unixSeconds)) {
            return null;
        }

        return $payload;
    }
}
