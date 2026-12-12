<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Identify the account setting affected by a SECURITY operation.
 *
 * The device receives the exact feature name alongside the enable or disable instruction. A new
 * feature requires explicit protocol support.
 */
enum SecurityFeature: string
{
    case Mfa = 'MFA';
    case Passkey = 'PASSKEY';
}
