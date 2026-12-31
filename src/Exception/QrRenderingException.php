<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Report failure to produce one complete PNG for a registration or operation.
 *
 * The built-in renderer discards backend exceptions that may contain input bytes.
 * Integrators should apply the same policy to custom renderers and avoid displaying
 * or storing partial image output after an error.
 */
class QrRenderingException extends AuthenticatorException
{
}
