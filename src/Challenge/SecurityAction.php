<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Represent the requested state change of a security feature.
 *
 * Explicit wire values preserve the direction of the operation even if the service changes its current
 * state while confirmation is pending.
 */
enum SecurityAction: string
{
    case Enable = 'ENABLE';
    case Disable = 'DISABLE';
}
