<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Catch failures that prevent the SDK from completing a requested operation.
 *
 * At the application boundary, distinguish failures in configuration or local processing
 * from an ordinary incorrect submission. An unmatched OTP returns null and an unmatched
 * challenge returns false. Neither outcome warrants granting access or advancing state.
 */
class AuthenticatorException extends \RuntimeException
{
}
