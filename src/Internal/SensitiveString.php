<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal;

use JsonSerializable;
use SensitiveParameterValue;

/**
 * Store one opaque byte sequence for a domain-specific disclosure method.
 *
 * PHP's parameter wrapper keeps the underlying string out of ordinary property
 * exports. Diagnostic redaction also covers any additional public metadata
 * attached to the result. Callers control the lifetime of disclosed copies.
 *
 * @internal
 */
abstract readonly class SensitiveString implements JsonSerializable
{
    use RedactsSensitiveData;

    private SensitiveParameterValue $protectedValue;

    /**
     * Preserve binary keys and textual credentials without format inference.
     *
     * A concrete type performs its own validation first. No trimming, encoding
     * or numeric conversion can remove a leading zero or embedded NUL here.
     *
     * @param string $contents Exact credential, response or transport payload.
     */
    protected function __construct(#[\SensitiveParameter] string $contents)
    {
        $this->protectedValue = new SensitiveParameterValue($contents);
    }

    /**
     * Release the original bytes to a concrete disclosure operation.
     *
     * Distinct public methods make a raw key, a setup link and a challenge
     * difficult to confuse even though PHP represents all three as strings.
     *
     * @return string Unmodified bytes supplied to the protected constructor.
     */
    final protected function contents(): string
    {
        /**
         * PHP's opaque container accepts mixed values. Only the typed constructor
         * initializes this readonly field, so its payload is always a string.
         *
         * @var string $contents
         */
        $contents = $this->protectedValue->getValue();

        return $contents;
    }
}
