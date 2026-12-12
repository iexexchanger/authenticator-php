<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal;

use LogicException;

/**
 * Prevent accidental disclosure when application diagnostics inspect credential objects.
 *
 * The same policy applies to nested results such as an enrollment containing both a key and an encoded
 * URI. Explicit disclosure methods remain available to trusted application code.
 *
 * @internal
 */
trait RedactsSensitiveData
{
    /**
     * Replace all object properties in debug output, including account labels and nested credentials.
     *
     * @return array{value: string} A fixed marker independent of the contents or their length.
     */
    public function __debugInfo(): array
    {
        return ['value' => '[REDACTED]'];
    }

    /**
     * Prevent a parent response object from exporting private data through json_encode().
     *
     * @return string A constant redaction marker suitable for nested JSON values.
     */
    public function jsonSerialize(): string
    {
        return '[REDACTED]';
    }

    /**
     * Block implicit export into queues, caches or other serialized object graphs.
     *
     * @return never
     *
     * @throws LogicException On every attempt to serialize a sensitive object.
     */
    public function __serialize(): never
    {
        throw new LogicException('Sensitive data cannot be serialized.');
    }

    /**
     * Reject reconstruction through PHP's serialization format before accepting any properties.
     *
     * @param array<array-key, mixed> $data Untrusted property values supplied by the PHP runtime.
     *
     * @return never
     *
     * @throws LogicException On every attempt to bypass the normal construction path.
     */
    public function __unserialize(#[\SensitiveParameter] array $data): never
    {
        throw new LogicException('Sensitive data cannot be unserialized.');
    }
}
