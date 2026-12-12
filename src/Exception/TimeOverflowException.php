<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The end of a time step cannot be represented as a PHP integer.
 *
 * A time-based code requires a complete validity interval. Returning a truncated or floating-point
 * timestamp could change which interval the caller accepts.
 */
final class TimeOverflowException extends AuthenticatorException
{
}
