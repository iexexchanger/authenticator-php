<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

// Issue a new credential only when adding a device or deliberately replacing its key.
$totp = Authenticator::totp();
$enrollment = $totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

// The manual key and URI represent the same credential. Show both only to the intended user.
$registrationUri = $enrollment->uri;
$manualKey = $enrollment->secret->revealBase32();

if (strlen($manualKey) !== 52) {
    throw new RuntimeException('Unexpected iEX key length.');
}

// The display settings are public. The secret and setup URI stay out of the output.
$profile = $totp->profile();

printf(
    "Enrollment created for %d digits every %d seconds.\n",
    $profile->digits,
    $profile->periodSeconds,
);
