<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Select the address category used for a payout destination change.
 *
 * The device receives the exact value alongside SET and the new address. The
 * issuer must validate the actual IBAN or wallet address for its intended use
 * before asking for confirmation. The category only identifies what to display.
 */
enum DestinationType: string
{
    case Iban = 'IBAN';
    case Wallet = 'WALLET';
}
