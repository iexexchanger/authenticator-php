<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The supplied operation cannot be expressed by the selected Scan protocol.
 *
 * Review the service identifier, original amount, target and validity interval before issuing a new
 * challenge. Never shorten a target to force it into the wire format.
 */
final class InvalidChallengeException extends AuthenticatorException
{
}
