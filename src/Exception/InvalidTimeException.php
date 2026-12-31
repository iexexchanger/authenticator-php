<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Reject a Unix timestamp or prior acceptance step below zero.
 *
 * The Unix epoch and step zero are valid inputs. Pass null for absent acceptance
 * history and check the source and unit of any invalid integer before repeating
 * a verification attempt.
 */
final class InvalidTimeException extends AuthenticatorException
{
}
