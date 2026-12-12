<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\TotpProfile;

require dirname(__DIR__) . '/vendor/autoload.php';

$totp = Authenticator::totp();
$enrollment = $totp->enroll(
    issuer: 'Example',
    accountName: 'demo+primary@example.test',
);

// Import through the same module to enforce its profile and retain the original key.
$parsed = $totp->import(
    uri: $enrollment->uri->reveal(),
);

// The profile helper compares the algorithm, width and period. The parser also checks the key length.
if (!$parsed->profile instanceof TotpProfile || !$parsed->profile->matchesIexParameters()) {
    throw new RuntimeException('Unexpected TOTP profile.');
}

if ($parsed->accountName !== 'demo+primary@example.test') {
    throw new RuntimeException('Account label mismatch.');
}

echo "The iEX enrollment was parsed.\n";
