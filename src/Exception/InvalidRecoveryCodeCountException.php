<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Reject an unsupported number of replacement recovery credentials.
 *
 * The resource accepts one through 100 independent values per batch and checks
 * that budget before requesting random bytes. A rejected request leaves the
 * host's existing recovery set in effect.
 */
final class InvalidRecoveryCodeCountException extends AuthenticatorException
{
}
