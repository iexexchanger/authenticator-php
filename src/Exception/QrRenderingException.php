<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The renderer could not produce a complete PNG for the requested input.
 *
 * The built-in backend discards third-party diagnostics that may include the secret-bearing URI. A
 * failed call never returns a partial image.
 */
class QrRenderingException extends AuthenticatorException
{
}
