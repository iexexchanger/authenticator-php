<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * A caller supplied a timestamp or prior step before the Unix epoch.
 *
 * Both inputs are measured from zero. For a credential with no accepted step, pass null explicitly
 * instead of a negative sentinel.
 */
final class InvalidTimeException extends AuthenticatorException
{
}
