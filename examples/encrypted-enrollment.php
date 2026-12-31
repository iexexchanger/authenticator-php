<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();
$pending = $auth->totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

/*
 * Replace the fixed second with a trusted issuance time in a service.
 * Store the pending credential and its exclusive deadline. Require a
 * device response before that deadline and close the pending record once.
 */
$issuedAt = 1_700_000_000;
$packet = $auth->enrollment->encrypt($pending, unixSeconds: $issuedAt);

if ($packet->expiresAt !== $issuedAt + 300) {
    throw new RuntimeException('Unexpected enrollment deadline.');
}

/*
 * Show the image in one channel and send the unlock key separately over
 * another authenticated channel. Anyone holding both can recover the key
 * even after the pending record expires. This demo delivers neither.
 */
$png = $auth->qr->renderPng($packet->qr);
$unlockKey = $packet->unlockKey();

if (!str_starts_with($png, "\x89PNG\r\n\x1a\n") || strlen($unlockKey) !== 43) {
    throw new RuntimeException('Unexpected encrypted enrollment format.');
}

echo "Prepared a five-minute encrypted enrollment and a separate unlock key.\n";
