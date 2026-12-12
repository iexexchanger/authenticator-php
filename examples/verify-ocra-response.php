<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

// Keep the eight-digit question as a string so that the leading zeros in this RFC 6287 example survive.
$secret = Authenticator::secrets()->fromBytes('12345678901234567890');

$isValid = Authenticator::ocra()->verify(
    secret: $secret,
    question: '00000000',
    response: '237653',
);

if (!$isValid) {
    throw new RuntimeException('The OCRA example did not match.');
}

echo "The OCRA response matched.\n";
