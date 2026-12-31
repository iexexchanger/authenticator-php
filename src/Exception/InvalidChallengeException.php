<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Reject an operation the device cannot display exactly as requested.
 *
 * Review the selected action, identity, amount, destination and deadline before issuing
 * another request. Changing precision or shortening an identifier changes the operation
 * the user would be asked to approve.
 */
final class InvalidChallengeException extends AuthenticatorException
{
}
