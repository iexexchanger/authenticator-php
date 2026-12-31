<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Configuration;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\TimeBasedCodeVerifier;

require dirname(__DIR__) . '/vendor/autoload.php';

/**
 * Demonstrate a handler that needs only the selected profile's verifier.
 *
 * The public iEX samples use the first interval. The handler can check
 * either format without inspecting the string to guess its protocol.
 *
 * @param TimeBasedCodeVerifier $verifier Verifier selected from the trusted registration.
 * @param SharedSecret $secret Public 32-byte test key for the reference case.
 * @param string $code Case-sensitive device output including all six symbols.
 *
 * @return void
 *
 * @throws RuntimeException If the sample does not match step zero.
 */
function checkFirstInterval(
    TimeBasedCodeVerifier $verifier,
    #[\SensitiveParameter] SharedSecret $secret,
    #[\SensitiveParameter] string $code,
): void {
    $match = $verifier->verify(secret: $secret, code: $code, unixSeconds: 0);

    if ($match === null || $match->matchedStep !== 0) {
        throw new RuntimeException('An iEX text fixture did not match step zero.');
    }
}

/*
 * Row 1 of each public iEX text fixture shares a reference key. Real
 * devices receive independent keys and keep their original display width.
 */
$auth = new Authenticator(new Configuration(mixedLength: 6, letterLength: 6));
$secret = $auth->secrets->fromBytes('12345678901234567890123456789012');

checkFirstInterval($auth->mixed, $secret, 'WC8P33');
checkFirstInterval($auth->letters, $secret, 'SZAIIP');

echo "Both text profiles matched through the same verifier contract.\n";
