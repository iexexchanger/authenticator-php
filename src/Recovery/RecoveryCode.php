<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Recovery;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Hold a single backup credential until the application is ready to disclose it.
 *
 * A recovery code is independent of the device key and the current time. The application is
 * responsible for invalidating the value after successful redemption.
 */
final readonly class RecoveryCode extends SensitiveString
{
    /**
     * Wrap one value generated as part of a recovery batch.
     *
     * @internal Created by RecoveryCodeGenerator.
     *
     * @param string $code Unpadded Base32 encoding of 128 random bits.
     */
    public function __construct(#[\SensitiveParameter] string $code)
    {
        parent::__construct($code);
    }

    /**
     * Expose the backup value for secure delivery to the account holder.
     *
     * @return string The complete 26-character code, with no spaces or display separators.
     */
    public function reveal(): string
    {
        return $this->contents();
    }
}
