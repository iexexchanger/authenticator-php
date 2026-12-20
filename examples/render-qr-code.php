<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$registration = Authenticator::totp()->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
    searchDomain: 'login.example.test',
);

// The built-in PNG renderer requires bacon/bacon-qr-code, GD, Iconv and Ctype.
$png = Authenticator::qr()->renderPng($registration->uri);

if (!str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
    throw new RuntimeException('Expected an in-memory PNG image.');
}

echo "The enrollment QR was rendered in memory.\n";
