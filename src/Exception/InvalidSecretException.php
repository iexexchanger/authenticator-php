<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Indicate that key material is incompatible with its representation or profile.
 *
 * Manual keys must decode canonically before the SDK measures the binary length.
 * An imported key can satisfy general bounds while failing a particular profile's
 * exact byte requirement. Verify the issuer's original settings and encoding.
 */
final class InvalidSecretException extends AuthenticatorException
{
}
