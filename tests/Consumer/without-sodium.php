<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use RuntimeException;

$root = $argv[1] ?? dirname(__DIR__, 2);
require $root . '/vendor/autoload.php';

/*
 * The parent process starts this consumer with one Sodium function disabled.
 * Issuance must report an unavailable provider through the SDK contract.
 * Returning an unprotected setup link or a partial result is never acceptable.
 */
$auth = new Authenticator();
$pending = $auth->totp->enroll('Example', 'provider-check');

try {
    $auth->enrollment->encrypt($pending, unixSeconds: 1000);

    throw new RuntimeException('Encrypted enrollment succeeded with an incomplete provider.');
} catch (CodeGenerationException $failure) {
    if ($failure->getPrevious() !== null) {
        throw new RuntimeException('The enrollment error retained provider details.');
    }
}

/*
 * Enrollment delivery is optional. The same client must remain able to
 * authenticate an existing device with the public RFC 6238 example.
 */
$secret = $auth->secrets->fromBytes('12345678901234567890123456789012');
$match = $auth->totp->verify($secret, '46119246', 59);

if ($match?->matchedStep !== 1) {
    throw new RuntimeException('Verification unexpectedly depended on the enrollment provider.');
}
