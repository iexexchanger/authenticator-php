<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();

/*
 * Create one pending registration per device. The manual key and the QR
 * must come from this same object. A second enroll() call issues a new key.
 * The optional hostname lets the user find the entry in the iEX app.
 */
$pending = $auth->totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
    searchDomain: 'login.example.test',
);

/*
 * Simulate the device entering the manual key. A real service receives
 * only the code from the device and checks it against its pending key.
 * Use a server time sample at verification, here fixed for the simulation.
 */
$manualKey = $pending->secret->revealBase32();
$deviceKey = $auth->secrets->fromBase32($manualKey);
$unixSeconds = 1_700_000_000;
$display = $auth->totp->generate(secret: $deviceKey, unixSeconds: $unixSeconds);

$proof = $auth->totp->verify(
    secret: $pending->secret,
    code: $display->code->reveal(),
    unixSeconds: $unixSeconds,
);

if ($proof === null || $proof->matchedStep !== $display->timeStep) {
    throw new RuntimeException('The simulated device failed its first check.');
}

/*
 * Activation and recording the first accepted step belong in the same
 * application transaction. This example leaves no credential behind.
 */
echo "The simulated device confirmed its pending enrollment.\n";
