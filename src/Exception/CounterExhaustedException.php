<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * A HOTP credential has reached its final representable position.
 *
 * There is no successor for a successful verification. A new registration is required before the
 * service can advance another counter for this credential.
 */
final class CounterExhaustedException extends AuthenticatorException
{
}
