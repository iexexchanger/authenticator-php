<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Base exception for SDK operations that could not be completed.
 *
 * Catch this type at the integration boundary when all configuration, input and processing errors
 * share a reporting policy. An incorrect user response is represented by null or false.
 */
class AuthenticatorException extends \RuntimeException
{
}
