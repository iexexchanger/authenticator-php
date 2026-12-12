<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

// Use the public RFC 6238 vector here. The host supplies the credential and trusted time during verification.
$base32Secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA';
$submittedCode = '46119246';
$unixSeconds = 59;
$lastAcceptedStep = null;

$totp = Authenticator::totp();
$secret = Authenticator::secrets()->fromBase32($base32Secret);

$match = $totp->verify(
    secret: $secret,
    code: $submittedCode,
    unixSeconds: $unixSeconds,
    lastAcceptedStep: $lastAcceptedStep,
);

if ($match === null) {
    throw new RuntimeException('The example code did not match.');
}

// The application must accept the returned step at most once before granting access.
$matchedStep = $match->matchedStep;
echo "The TOTP example matched.\n";
