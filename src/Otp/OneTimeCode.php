<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Otp;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Preserve the exact characters displayed by an authenticator.
 *
 * The string may contain leading zeros or letters. Keeping it in a dedicated value object prevents
 * numeric conversion and accidental inclusion in routine diagnostics.
 */
final readonly class OneTimeCode extends SensitiveString
{
    /**
     * Wrap the value after the selected algorithm has applied its width and alphabet rules.
     *
     * @internal Created by the code generator.
     *
     * @param string $code Complete fixed-width representation including leading zeros.
     */
    public function __construct(#[\SensitiveParameter] string $code)
    {
        parent::__construct($code);
    }

    /**
     * Read the code for an authorized display or interoperability check.
     *
     * @return string Exact output of the selected algorithm. Keep this value out of logs.
     */
    public function reveal(): string
    {
        return $this->contents();
    }
}
