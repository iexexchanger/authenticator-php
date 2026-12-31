<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidRecoveryCodeCountException;
use IEXExchanger\Authenticator\Internal\RandomBytes;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;
use IEXExchanger\Authenticator\Recovery\RecoveryCode;

/**
 * Issue independent backup values for an authenticated account holder.
 *
 * Each value is unrelated to the device seed and previous recovery batches.
 * The host owns secure delivery, replacement and atomic redemption against
 * its stored verification material. The resource keeps no list of issued values.
 */
final readonly class RecoveryCodes
{
    private const int MAX_BATCH_SIZE = 100;
    private const int BYTES_PER_CODE = 16;

    /**
     * Produce a complete set of 128-bit recovery credentials.
     *
     * Each code uses a fresh draw from the operating system. If a draw fails,
     * the method throws before returning any part of the requested batch.
     *
     * @param int $count Number of backup credentials to issue, from 1 through 100.
     *
     * @return list<RecoveryCode> Opaque values in issuance order, ready for controlled disclosure.
     *
     * @throws InvalidRecoveryCodeCountException If the requested count is outside the per-call budget.
     * @throws CodeGenerationException If the operating system cannot complete the batch.
     */
    public function generate(int $count = 10): array
    {
        if ($count < 1 || $count > self::MAX_BATCH_SIZE) {
            throw new InvalidRecoveryCodeCountException('A recovery batch must contain 1 to 100 codes.');
        }

        $batch = [];

        for ($issued = 0; $issued < $count; ++$issued) {
            $entropy = RandomBytes::generate(self::BYTES_PER_CODE);
            $batch[] = new RecoveryCode(Base32Codec::encode($entropy));
        }

        return $batch;
    }
}
