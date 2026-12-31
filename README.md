# iEX Authenticator for PHP

Enroll a device, check a one-time code or verify a response to a specific operation. All three run locally. You supply the original credential and trusted time or counter. The SDK needs no iEX account, network connection or database.

[Device enrollment](#enroll-a-device) · [Profiles](#choose-a-profile) · [One-time acceptance](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Changes in 2.0](CHANGELOG.md)

## Install

Use **64-bit PHP 8.5** with Intl, Hash, PCRE and Random. Composer installs the Base32 codec. The core works without an image encoder or Sodium.

When your Composer repository provides the 2.x release, install it in the application.

```sh
composer require iexexchanger/authenticator-php:^2.0
```

For a standalone installation, verify the supplied checksum, extract `authenticator-php.zip` into an empty directory and run `composer install --no-dev --optimize-autoloader` there. The examples below run from that directory or from an application root containing `vendor/autoload.php`.

## Verify a sign-in

Start with the public SHA-256 example from [RFC 6238 Appendix B](https://www.rfc-editor.org/rfc/rfc6238#appendix-B). At Unix second 59 the code belongs to step 1. The same code expires at second 60.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require __DIR__ . '/vendor/autoload.php';

$auth = new Authenticator();
$secret = $auth->secrets->fromBytes('12345678901234567890123456789012');

$match = $auth->totp->verify(
    secret: $secret,
    code: '46119246',
    unixSeconds: 59,
    lastAcceptedStep: 0,
);

if ($match === null) {
    throw new RuntimeException('The reference code did not match.');
}

echo $match->matchedStep, PHP_EOL;
```

For a real sign-in, load the device's protected key with `fromBytes()` or `fromBase32()`. Keep the submitted code as a string, including leading zeros. Supply whole Unix seconds from the server. Pass `null` for missing history only. Step zero is valid.

**Before granting access**, atomically record `matchedStep` only if the active credential version and the stored step still match the values used for verification. Reject the attempt if either changed. The SDK keeps no history. See the [transaction example](SECURITY.md#consume-a-match-once).

## Enroll a device

Choose the profile before generating the key. This example uses the conventional six-digit preset. Each call to `enroll()` produces a different key, even for the same account.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Configuration;
use IEXExchanger\Authenticator\Profile\TotpProfile;

require __DIR__ . '/vendor/autoload.php';

$auth = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
$pending = $auth->totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

$restored = $auth->totp->import($pending->uri->reveal());

if ($restored->accountName !== $pending->accountName) {
    throw new RuntimeException('Unexpected setup identity.');
}
```

1. Save the pending key and profile with the intended user and an expiry.
2. Show the setup URI as a local QR image or disclose `$pending->secret->revealBase32()` for manual entry. Both grant access to the same key.
3. Verify the first code from the device against that pending key. Activate the credential and consume its first match in one transaction.

The example reads its own URI to demonstrate profile checking. Only a successful proof from the user's device confirms possession. To add a device-local search hint, pass `searchDomain: 'example.test'`. Omit it for a standard link.

## Choose a profile

Use a named resource for a configured default. For an existing device, pass its trusted settings to `$auth->forProfile($profile)`. This selects one resource and leaves the defaults unchanged.

| Resource | Issuance defaults | Result of `verify()` |
| --- | --- | --- |
| `$auth->totp` | SHA-256, 8 digits, 30 seconds, 32-byte key | Matched step and signed offset, or `null` |
| `$auth->hotp` | SHA-1, 6 digits, counter starts at 0 | Matched and next counter, or `null` |
| `$auth->mixed` | 8 letters and digits, 30 seconds | Same as TOTP |
| `$auth->letters` | 8 uppercase letters, 30 seconds | Same as TOTP |
| `$auth->ocra` | OCRA QN08, 8-digit question, 6-digit answer | `bool` for the original question |
| `$auth->scan` | iEX Scan, 8-digit response | `bool` for the stored operation, service and deadline |

`TotpProfile::compatible()` selects SHA-1, six digits and 30 seconds. For another issuer, construct `TotpProfile` with its `HmacAlgorithm`, `digits` and `periodSeconds`. The registration URI cannot express the strict iEX key policy. Retain that policy in the device record.

For example, a handler can receive only the counter verifier selected for its device.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\HotpProfile;

require __DIR__ . '/vendor/autoload.php';

$auth = new Authenticator();
$counter = $auth->forProfile(new HotpProfile(digits: 6));
$match = $counter->verify(
    secret: $auth->secrets->fromBytes('12345678901234567890'),
    code: '254676',
    expectedCounter: 3,
    lookAhead: 2,
);

if ($match === null || $match->nextCounter !== 6) {
    throw new RuntimeException('Expected a match at position 5.');
}
```

The default time window checks the current step. `TimeStepWindow` allows up to two earlier and two later steps independently. HOTP permits up to ten extra forward positions. If the code matches more than one counter, verification returns `null`.

## Setup tools and approvals

| Task | Operation | Requirement |
| --- | --- | --- |
| Inspect one link or a batch | `$auth->enrollment->parse($uri)` or `parseBatch($uris)` | Check issuer and account independently. Use the selected resource's `import()` for a known profile. |
| Protect a pending setup | `$auth->enrollment->encrypt($pending, $unixSeconds)` | Enable Sodium. Render the returned `qr`, deliver `unlockKey()` separately and enforce the five-minute expiry. |
| Render a PNG in memory | `$auth->qr->renderPng($pending->uri)` | Install `bacon/bacon-qr-code:^3.1` and enable GD with PNG, Ctype and Iconv, or supply a trusted `qrRenderer`. |
| Issue recovery codes | `$auth->recovery->generate()` | Ten by default. The host protects, replaces and redeems each value once. |
| Request a Scan approval | `$auth->scan->forPayment(...)` | Keep the exact payload, including amount spelling. Check the original service and consume the operation once. |

A wrong code returns `null` or `false` as shown above. Invalid configuration, unusable keys and operational failures raise typed exceptions under `IEXExchanger\Authenticator\Exception\AuthenticatorException`. Keep all failure paths closed to authorization.

## Develop from source

The [eleven runnable examples](https://github.com/iexexchanger/authenticator-php/tree/main/examples) cover enrollment, setup protection, code verification, recovery and Scan. Use a source checkout with the optional extensions and ZIP enabled.

```sh
composer install
composer check
```

The checks run PHPUnit, PHPStan, Pint and the examples, then build and inspect `dist/authenticator-php.zip`. See [architecture and extension points](ARCHITECTURE.md) for the call paths and release checks.
