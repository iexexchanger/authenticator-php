<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The complete payload cannot fit in the built-in renderer's QR format.
 *
 * A valid enrollment link can be longer than a QR code permits. The caller can use the original setup
 * URI or offer manual entry without losing any fields.
 */
final class QrCapacityExceededException extends QrRenderingException
{
}
