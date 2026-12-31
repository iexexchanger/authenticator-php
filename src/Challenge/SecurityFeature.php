<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Name the protection setting shown during an account security review.
 *
 * These wire names are interpreted by the mobile device. A host adding a new
 * setting must first agree on the corresponding display and protocol behavior
 * before extending this closed list.
 */
enum SecurityFeature: string
{
    case Mfa = 'MFA';
    case Passkey = 'PASSKEY';
}
