<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The requested batch size is outside the supported issuance range.
 *
 * The generator validates the count before allocating the result or requesting randomness. A rejected
 * request therefore produces no recovery codes.
 */
final class InvalidRecoveryCodeCountException extends AuthenticatorException
{
}
