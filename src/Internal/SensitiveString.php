<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal;

use JsonSerializable;
use SensitiveParameterValue;

/**
 * Keep secret text and binary values out of common diagnostic and serialization paths.
 *
 * PHP's opaque parameter container also protects the underlying string from var_export().
 * Each domain type controls how its value can be disclosed. The SDK cannot erase copies
 * of a string that callers already obtained.
 *
 * @internal
 */
abstract readonly class SensitiveString implements JsonSerializable
{
    use RedactsSensitiveData;

    private SensitiveParameterValue $contents;

    /**
     * Preserve every byte, including leading zeros in codes and NUL bytes in binary keys.
     *
     * @param string $contents The exact value produced or validated by the concrete type.
     */
    protected function __construct(#[\SensitiveParameter] string $contents)
    {
        $this->contents = new SensitiveParameterValue($contents);
    }

    /**
     * Read the protected bytes for an explicit disclosure method in a concrete type.
     *
     * @return string The unmodified input. The constructor only accepts strings.
     */
    final protected function contents(): string
    {
        /** @var string $contents */
        $contents = $this->contents->getValue();

        return $contents;
    }
}
