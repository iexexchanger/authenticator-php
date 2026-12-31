<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Qr;

/**
 * Keep the encrypted enrollment envelope and the built-in image encoder on the same byte budget.
 *
 * A single byte-mode segment in a version 40 symbol at correction level M can carry 2,331 bytes.
 * The enrolled device receives an ASCII representation, including any escaping and framing.
 * Callers must measure that final representation without trimming or splitting the payload.
 *
 * @internal
 */
final class QrCapacity
{
    public const int MAX_BYTES = 2331;
}
