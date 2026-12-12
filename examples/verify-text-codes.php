<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

// The public fixtures share one reference key. Issue independent keys for actual registrations.
$secret = Authenticator::secrets()->fromBytes('12345678901234567890123456789012');
$mixed = Authenticator::mixedCodes(length: 8);
$letters = Authenticator::letterCodes(length: 8);

$mixedMatch = $mixed->verify(
    secret: $secret,
    code: 'LCV56P3S',
    unixSeconds: 0,
);

$letterMatch = $letters->verify(
    secret: $secret,
    code: 'EEUIWYXA',
    unixSeconds: 0,
);

if ($mixedMatch === null || $letterMatch === null) {
    throw new RuntimeException('A text example did not match.');
}

echo "Both text profiles matched.\n";
