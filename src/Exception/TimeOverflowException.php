<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Indicate a time interval whose exclusive endpoint cannot fit in a PHP integer.
 *
 * A valid start alone is insufficient to describe the entire OTP interval. Check
 * the supplied units and trusted clock. Rounding to a floating-point value could
 * place a submission in the wrong step.
 */
final class TimeOverflowException extends AuthenticatorException
{
}
