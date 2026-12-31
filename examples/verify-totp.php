<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();

/*
 * RFC 6238 Appendix B uses a public SHA-256 key at Unix second 59.
 * A sign-in handler reads the protected key and last step from the same
 * device record. Step zero is a valid previous acceptance.
 */
$secret = $auth->secrets->fromBase32('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA');
$submittedCode = '46119246';
$unixSeconds = 59;

$match = $auth->totp->verify(
    secret: $secret,
    code: $submittedCode,
    unixSeconds: $unixSeconds,
    lastAcceptedStep: 0,
);

if ($match === null || $match->matchedStep !== 1) {
    throw new RuntimeException('The RFC 6238 reference did not match the expected step.');
}

/*
 * Simulate a subsequent request after the host has recorded the match.
 * A real host must conditionally advance the stored step before granting
 * access. Two concurrent requests can otherwise observe the same history.
 */
$repeated = $auth->totp->verify(
    secret: $secret,
    code: $submittedCode,
    unixSeconds: $unixSeconds,
    lastAcceptedStep: $match->matchedStep,
);

if ($repeated !== null) {
    throw new RuntimeException('A previously accepted step matched again.');
}

echo "TOTP matched at step 1 and was rejected with updated history.\n";
