<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * A setup link, label or group of registrations violates the enrollment contract.
 *
 * A failed batch returns no partial results. Error messages omit the input link, its secret and the
 * associated account label.
 */
final class InvalidEnrollmentException extends AuthenticatorException
{
}
