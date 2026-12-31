<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Reject a moving factor that precedes the first supported position.
 *
 * Check the stored event counter before continuing. An initial position of zero
 * is valid, and a missing counter requires an explicit decision by the issuer.
 * Resetting a previously consumed position would make earlier events eligible again.
 */
final class InvalidCounterException extends AuthenticatorException
{
}
