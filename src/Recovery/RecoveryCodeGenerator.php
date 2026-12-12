<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Recovery;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidRecoveryCodeCountException;
use IEXExchanger\Authenticator\Internal\RandomBytes;
use IEXExchanger\Authenticator\Internal\Secret\Base32Codec;

/**
 * Issue a new batch of independent backup credentials for an account holder.
 *
 * The application chooses when to show or invalidate a batch. The generator has no record of earlier
 * batches and cannot determine whether a given value was redeemed.
 */
final readonly class RecoveryCodeGenerator
{
    private const int MAX_COUNT = 100;

    /**
     * Draw 128 independent random bits for each code and encode them as 26 Base32 characters.
     *
     * The per-call limit bounds memory consumption. If randomness fails partway through a batch, the
     * caller receives an exception and no partial result.
     *
     * @param int $count Number of values to issue, from 1 to 100. The default is 10.
     *
     * @return list<RecoveryCode> Fresh codes in issuance order with explicit disclosure methods.
     *
     * @throws InvalidRecoveryCodeCountException If the requested batch size is out of range.
     * @throws CodeGenerationException If the operating system cannot supply secure randomness.
     */
    public function generate(int $count = 10): array
    {
        if ($count < 1 || $count > self::MAX_COUNT) {
            throw new InvalidRecoveryCodeCountException('A recovery batch must contain 1 to 100 codes.');
        }

        $codes = [];

        for ($index = 0; $index < $count; ++$index) {
            $randomBytes = RandomBytes::generate(16);
            $codes[] = new RecoveryCode(Base32Codec::encode($randomBytes));
        }

        return $codes;
    }
}
