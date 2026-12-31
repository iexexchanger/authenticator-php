<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Indicate that a complete message exceeds the local single-symbol byte budget.
 *
 * The final URI may grow when labels are escaped. Keep the original credential and
 * offer a supported local delivery method that preserves every field. A truncated
 * link could change the device settings or leave the setup unusable.
 */
final class QrCapacityExceededException extends QrRenderingException
{
}
