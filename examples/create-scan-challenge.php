<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;

require dirname(__DIR__) . '/vendor/autoload.php';

// Capture a single trusted time sample when creating a real request. The timestamps here are synthetic.
$context = new ScanContext(
    serviceId: 'demo',
    unixSeconds: 40,
    expiresAt: 160,
);

$challenge = Authenticator::scan()->forPayment(
    context: $context,
    amount: '45.1200',
    asset: 'USD',
    recipient: 'example-recipient',
);

// Keep these exact bytes for comparison. Reformatting the amount would change the authenticated message.
$originalPayload = $challenge->revealPayload();
echo "Scan payment challenge created.\n";
