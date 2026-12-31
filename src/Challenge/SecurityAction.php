<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Select the requested final state of an account protection feature.
 *
 * A Scan review shows an explicit enable or disable instruction. Apply that same
 * instruction after acceptance and check any state prerequisites in the host's
 * transaction before changing the account.
 */
enum SecurityAction: string
{
    case Enable = 'ENABLE';
    case Disable = 'DISABLE';
}
