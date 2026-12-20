<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$registration = Authenticator::totp()->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
    searchDomain: 'пример.рф',
);
$packet = Authenticator::encryptedEnrollment($registration, unixSeconds: time());
$png = Authenticator::qr()->renderPng($packet->qr);

// Deliver the unlock key independently of the image. Never log either value.
// Consume the pending registration once, after verifying a code before expiry.
if (strlen($packet->unlockKey()) !== 43 || !str_starts_with($png, "\x89PNG")) {
    throw new RuntimeException('Unexpected encrypted enrollment format.');
}

echo "Encrypted setup rendered in memory.\n";
