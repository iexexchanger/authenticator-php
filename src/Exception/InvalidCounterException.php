<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * A caller supplied a negative HOTP position.
 *
 * Counters are non-negative integers. The value zero is valid for enrollment and verification and must
 * remain distinct from a missing counter.
 */
final class InvalidCounterException extends AuthenticatorException
{
}
