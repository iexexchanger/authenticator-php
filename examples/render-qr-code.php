<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();
$pending = $auth->totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

/*
 * The local renderer accepts the protected URI directly. Pass the returned
 * bytes to the authenticated setup screen with caching disabled. A copy of
 * this image contains everything needed to reproduce the device key.
 */
$png = $auth->qr->renderPng($pending->uri);

if (!str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
    throw new RuntimeException('The local renderer returned an unexpected image format.');
}

echo "Rendered the setup QR in memory.\n";
