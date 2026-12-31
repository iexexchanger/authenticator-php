<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Reject an incomplete, unsupported or inconsistent registration.
 *
 * The same failure category covers labels, URI parameters, profile mismatch and
 * batch limits. A rejected batch produces no usable partial result. Keep any
 * existing credential until the whole replacement has been validated and confirmed.
 */
final class InvalidEnrollmentException extends AuthenticatorException
{
}
