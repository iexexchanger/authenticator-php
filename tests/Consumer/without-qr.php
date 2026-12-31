<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\QrRendererUnavailableException;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use ReflectionClass;
use RuntimeException;

/*
 * A CI consumer supplies the directory of the extracted archive after
 * composer install --no-dev. Local developers can also run the same
 * script after a runtime-only installation in the source checkout.
 */
$root = $argv[1] ?? dirname(__DIR__, 2);
require $root . '/vendor/autoload.php';

$entryPoint = new ReflectionClass(Authenticator::class);

if ($entryPoint->getFileName() !== realpath($root . '/src/Authenticator.php')) {
    throw new RuntimeException('The autoloader resolved a different checkout.');
}

$auth = new Authenticator();
$registration = $auth->totp->enroll(
    issuer: 'Local integration',
    accountName: 'demo@example.test',
);
$imported = $auth->forProfile(TotpProfile::iex())->import($registration->uri->reveal());
$code = $auth->totp->generate($imported->secret, 59);

try {
    $auth->qr->renderPng($registration->uri);

    throw new RuntimeException('The runtime-only installation unexpectedly loaded the QR backend.');
} catch (QrRendererUnavailableException $exception) {
    if ($exception->getPrevious() !== null) {
        throw new RuntimeException('The renderer exposed an underlying error.');
    }
}

/*
 * The missing image backend must leave configured verifiers usable.
 * First confirm a newly issued credential, then compare a public RFC 4226
 * vector that is independent of the package's own generator.
 */
$match = $auth->totp->verify(
    secret: $registration->secret,
    code: $code->code->reveal(),
    unixSeconds: 59,
);

if ($match === null || $match->matchedStep !== 1) {
    throw new RuntimeException('The consumer failed to confirm the pending registration.');
}

$counter = $auth->hotp->verify(
    secret: $auth->secrets->fromBytes('12345678901234567890'),
    code: '755224',
    expectedCounter: 0,
);

if ($counter === null || $counter->matchedCounter !== 0 || $counter->nextCounter !== 1) {
    throw new RuntimeException('The consumer rejected the first public HOTP vector.');
}

echo "Core SDK passed without the optional QR renderer.\n";
