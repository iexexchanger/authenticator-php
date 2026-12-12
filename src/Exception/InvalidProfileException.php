<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * A requested algorithm setting or verification limit falls outside the supported range.
 *
 * Callers should select the original issuer profile. Silently reducing the width or widening the
 * window would change which submissions are eligible.
 */
final class InvalidProfileException extends AuthenticatorException
{
}
