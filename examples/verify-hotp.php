<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

// This RFC 4226 example starts at position 3. The submitted code belongs to position 5.
$secret = Authenticator::secrets()->fromBytes('12345678901234567890');
$hotp = Authenticator::hotp(digits: 6);

$match = $hotp->verify(
    secret: $secret,
    code: '254676',
    expectedCounter: 3,
    lookAhead: 2,
);

if ($match === null) {
    throw new RuntimeException('The HOTP example did not match.');
}

// The proposed successor follows the match. The caller decides when to advance the counter.
$nextCounter = $match->nextCounter;
echo "The HOTP example matched.\n";
