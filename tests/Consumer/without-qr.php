<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\QrRendererUnavailableException;
use RuntimeException;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

// This script runs after a production-only install, without PHPUnit or an image backend.
$totp = Authenticator::totp();
$registration = $totp->enroll(
    issuer: 'Local integration',
    accountName: 'demo@example.test',
);

$imported = $totp->import($registration->uri->reveal());
$code = $totp->generate($imported->secret, 59);

try {
    Authenticator::qr()->renderPng($registration->uri);

    throw new RuntimeException('The production-only fixture unexpectedly contains the optional QR backend.');
} catch (QrRendererUnavailableException $exception) {
    if ($exception->getPrevious() !== null) {
        throw new RuntimeException('The renderer exposed an underlying error.');
    }
}

// An unavailable image backend must have no effect on a subsequent verification.
$match = $totp->verify(
    secret: $registration->secret,
    code: $code->code->reveal(),
    unixSeconds: 59,
);

if ($match === null || $match->matchedStep !== 1) {
    throw new RuntimeException('The production-only consumer failed to verify its first code.');
}

echo "Core SDK passed without the optional QR renderer.\n";
