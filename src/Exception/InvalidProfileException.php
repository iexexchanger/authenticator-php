<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Identify issuer settings or verification bounds outside the supported policy.
 *
 * Review the original enrollment and selected time window or counter look-ahead.
 * Changing the code width or silently widening a search would alter the set of
 * submissions eligible for the same credential.
 */
final class InvalidProfileException extends AuthenticatorException
{
}
