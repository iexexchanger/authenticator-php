<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Identify the kind of payout details a user is being asked to replace.
 *
 * The wire value is paired with SET in a PAYOUT request. A wallet identifier and an IBAN must remain
 * distinguishable on the device.
 */
enum DestinationType: string
{
    case Iban = 'IBAN';
    case Wallet = 'WALLET';
}
