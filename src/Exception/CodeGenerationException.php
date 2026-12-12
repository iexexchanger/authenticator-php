<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The requested credential, nonce or code could not be generated.
 *
 * This covers an unavailable random source and exhaustion of a bounded text-code calculation. No
 * partial value or fallback algorithm is returned.
 */
final class CodeGenerationException extends AuthenticatorException
{
}
