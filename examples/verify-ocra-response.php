<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();
$secret = $auth->secrets->fromBytes('12345678901234567890');

/*
 * This public RFC 6287 example uses the QN08 suite. Save the original
 * question with its pending operation and expiry. Casting it to an
 * integer would lose seven of the eight required characters.
 */
$question = '00000000';
$response = '237653';

$matches = $auth->ocra->verify(
    secret: $secret,
    question: $question,
    response: $response,
);

if (!$matches) {
    throw new RuntimeException('The RFC 6287 reference answer did not match.');
}

/*
 * The host checks the pending record's owner and deadline and consumes
 * the question atomically. No operation is executed in this example.
 */
echo "The OCRA response matched the original eight-digit question.\n";
