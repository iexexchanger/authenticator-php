<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();

/*
 * In the RFC 4226 sample, a device has moved two positions ahead of
 * the service. A bounded search checks positions 3, 4 and 5. Keep the
 * submitted value as a string so that leading zeros survive.
 */
$secret = $auth->secrets->fromBytes('12345678901234567890');
$expectedCounter = 3;
$submittedCode = '254676';

$match = $auth->hotp->verify(
    secret: $secret,
    code: $submittedCode,
    expectedCounter: $expectedCounter,
    lookAhead: 2,
);

if ($match === null || $match->matchedCounter !== 5 || $match->nextCounter !== 6) {
    throw new RuntimeException('Unexpected counter transition for the RFC 4226 sample.');
}

/*
 * Advance from the stored expectation directly to the proposed successor.
 * A service writes 6 only if the same device still expects 3. A failed
 * conditional update means this request cannot authorize the sign-in.
 */
$repeated = $auth->hotp->verify(
    secret: $secret,
    code: $submittedCode,
    expectedCounter: $match->nextCounter,
);

if ($repeated !== null) {
    throw new RuntimeException('The previous code matched the next reference position.');
}

echo "HOTP matched at 5 and proposed 6 as the next counter.\n";
