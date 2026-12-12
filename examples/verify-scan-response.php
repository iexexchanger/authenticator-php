<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

// The trusted service supplies the original operation. This example uses a public iEX test vector.
$originalPayload = 'IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160';
$secret = Authenticator::secrets()->fromBytes('12345678901234567890123456789012');

$isValid = Authenticator::scan()->verify(
    secret: $secret,
    originalPayload: $originalPayload,
    expectedServiceId: 'demo',
    response: '92618646',
    unixSeconds: 40,
);

if (!$isValid) {
    throw new RuntimeException('The Scan example did not match.');
}

// The caller still owns one-time acceptance and execution of the reviewed operation.
echo "The Scan response matched.\n";
