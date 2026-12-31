<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();
$secret = $auth->secrets->fromBytes('12345678901234567890123456789012');

/*
 * Use the public withdrawal in row 1 of tests/Fixtures/actions.tsv.
 * The pending record supplies the issued bytes. The device registration
 * supplies the expected service ID independently of the submitted answer.
 */
$originalPayload = 'IEX-SIGN-2|demo|WITHDRAW|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160';
$expectedServiceId = 'demo';
$response = '53558314';

$matches = $auth->scan->verify(
    secret: $secret,
    originalPayload: $originalPayload,
    expectedServiceId: $expectedServiceId,
    response: $response,
    unixSeconds: 159,
);

if (!$matches) {
    throw new RuntimeException('The reference withdrawal did not match before expiry.');
}

/*
 * An authorization handler checks once with trusted current time, then
 * consumes a successful pending operation atomically. This second call
 * only illustrates that the deadline itself is outside the valid interval.
 */
$atDeadline = $auth->scan->verify(
    secret: $secret,
    originalPayload: $originalPayload,
    expectedServiceId: $expectedServiceId,
    response: $response,
    unixSeconds: 160,
);

if ($atDeadline) {
    throw new RuntimeException('The Scan response matched at its exclusive deadline.');
}

echo "The reference withdrawal matched before expiry and failed at its deadline.\n";
