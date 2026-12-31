<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Signal that the requested credential, nonce, envelope or code could not be produced.
 *
 * The original operation can fail if entropy or a required provider is unavailable, a
 * bounded text calculation exhausts its candidates, or a digest word cannot be decoded.
 * Keep the pending record unchanged and avoid substituting a weaker or different profile.
 */
final class CodeGenerationException extends AuthenticatorException
{
}
