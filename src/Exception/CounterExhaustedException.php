<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Report an HOTP position whose successor cannot be represented.
 *
 * Generation may still describe the final integer position. Verification requires
 * a position the host can persist after a match. Retire or replace the credential
 * before proceeding and keep the counter from wrapping back to zero.
 */
final class CounterExhaustedException extends AuthenticatorException
{
}
