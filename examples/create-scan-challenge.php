<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();

/*
 * The service ID comes from the selected Scan enrollment. Sample the
 * server time once at issuance and choose a deadline within 120 seconds.
 * Keep the amount in its original decimal spelling throughout the flow.
 */
$issuedAt = 1_700_000_000;
$context = new ScanContext(
    serviceId: 'demo',
    unixSeconds: $issuedAt,
    expiresAt: $issuedAt + 90,
);

$challenge = $auth->scan->forPayment(
    context: $context,
    amount: '45.1200',
    asset: 'USD',
    recipient: 'A-24',
);

/*
 * Save the original payload with the pending operation before showing
 * the challenge. Every new call to forPayment() supplies a fresh nonce.
 * To redisplay the current request, reuse the original challenge.
 */
$originalPayload = $challenge->revealPayload();

if (!str_starts_with($originalPayload, 'IEX-SIGN-1|demo|PAY|45.1200|USD|A-24|')) {
    throw new RuntimeException('The payment fields changed during issuance.');
}

echo "Prepared a Scan payment challenge with the original decimal precision.\n";
