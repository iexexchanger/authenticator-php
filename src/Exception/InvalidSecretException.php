<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * A key cannot be decoded or used with the selected credential format.
 *
 * The general import policy checks byte length and canonical encoding. A protocol can impose an
 * additional exact length when the key is used.
 */
final class InvalidSecretException extends AuthenticatorException
{
}
