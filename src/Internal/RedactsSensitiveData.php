<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal;

use LogicException;

/**
 * Give credentials and results containing credentials one diagnostic policy.
 *
 * Ordinary JSON and debug output use a constant marker. Native serialization
 * fails explicitly because restoring a placeholder as a live credential would
 * be ambiguous. Explicitly exported values remain the host's responsibility.
 *
 * @internal
 */
trait RedactsSensitiveData
{
    private const string MARKER = '[REDACTED]';

    /**
     * Hide the complete object when PHP asks for a diagnostic representation.
     *
     * Redacting the enclosing registration also keeps its account labels and
     * nested credential wrappers out of common print and dump operations.
     *
     * @return array{value: string} Fixed diagnostic shape independent of the payload and its size.
     */
    final public function __debugInfo(): array
    {
        return ['value' => self::MARKER];
    }

    /**
     * Replace the object wherever it appears within a JSON document.
     *
     * This covers a registration nested inside an application response as
     * well as standalone protected values passed directly to json_encode().
     *
     * @return string Constant disclosure marker without any credential metadata.
     */
    final public function jsonSerialize(): string
    {
        return self::MARKER;
    }

    /**
     * Stop an implicit export before PHP traverses private or nested fields.
     *
     * Queue and cache integrations must select the information they intend
     * to retain and apply their own storage protections to any disclosed bytes.
     *
     * @return never No native serialized form exists for protected objects.
     *
     * @throws LogicException Whenever PHP requests a serialization payload.
     */
    final public function __serialize(): never
    {
        throw new LogicException('Sensitive data cannot be serialized.');
    }

    /**
     * Reject reconstruction without invoking any validation or decoding hook.
     *
     * Restoring a credential requires an explicit representation and normal
     * profile checks. Native object graphs provide neither guarantee.
     *
     * @param array<array-key, mixed> $data Untrusted object fields supplied by PHP.
     *
     * @return never No field from the supplied graph is accepted.
     *
     * @throws LogicException Whenever PHP or an application requests reconstruction.
     */
    final public function __unserialize(#[\SensitiveParameter] array $data): never
    {
        throw new LogicException('Sensitive data cannot be unserialized.');
    }
}
