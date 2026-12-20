# iEX Authenticator PHP SDK

Enroll a device, verify a one-time code or check an operation response locally with PHP 8.5.
The application supplies credentials and trusted time or counters. The SDK has no connection,
session, database or framework dependency.

[Quickstart in Russian](docs/quickstart.ru.md) · [API reference](ARCHITECTURE.md) · [Examples](examples/README.md) · [Migration from v0.1.0](docs/migration.md) · [Security](SECURITY.md)

## Install from GitHub

Use 64-bit PHP 8.5 with Hash, Intl, PCRE and Random. Composer installs
`paragonie/constant_time_encoding` for Base32. Your Git client needs read access
to this private repository.

Run these commands in the application that will use the SDK.

```sh
composer config repositories.iex-authenticator git https://github.com/iexexchanger/authenticator-php.git
composer require 'iexexchanger/authenticator-php:^1.0'
```

For an existing v0.1.0 integration, read the [migration guide](docs/migration.md)
before updating the version constraint. Keep the original profile for each enrolled device.

## Verify a time-based code

Run this complete example from the package root after installing dependencies.
It uses a public [RFC 6238 test vector](https://www.rfc-editor.org/rfc/rfc6238#appendix-B).

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require __DIR__ . '/vendor/autoload.php';

$secret = Authenticator::secrets()->fromBytes('12345678901234567890123456789012');

$match = Authenticator::totp()->verify(
    secret: $secret,
    code: '46119246',
    unixSeconds: 59,
);

if ($match === null) {
    throw new RuntimeException('The reference code should match.');
}

echo $match->matchedStep; // 1
```

For a real sign-in, load the stored key with `Authenticator::secrets()->fromBase32($base32)`
or `fromBytes($bytes)`. Keep the submitted code as a string, including leading zeros.
Supply the server's current Unix second and the credential's `lastAcceptedStep`.
Pass `null` only when there is no previous step. A step of zero is valid.

The default check covers the current step. A `TimeStepWindow` allows up to two past
and two future steps. A match reports `matchedStep` and `offsetSteps`. The host must
accept the returned step atomically before granting access. The SDK retains no history.

## Production archive

Download `authenticator-php.zip` from the [release page](https://github.com/iexexchanger/authenticator-php/releases/latest).
It contains the PHP source, Composer manifest and six documentation files. Extract it into an
empty directory and run `composer install --no-dev --optimize-autoloader` there to use
it independently. Install the optional image dependencies only if you render [PNG codes](#enroll-a-device).

The [examples](examples/README.md) and [fixtures](tests/Fixtures/README.md) are part of
the source repository. From a full checkout with development dependencies and PHP Phar
enabled, run `composer package` to build `dist/authenticator-php.zip` and verify
each file against the source.

## Enroll a device

The following snippets assume Composer's autoloader is available.

Select the module once. Call `enroll()` once for each new registration or deliberate key rotation.

```php
use IEXExchanger\Authenticator\Authenticator;

$totp = Authenticator::totp();
$registration = $totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

$manualKey = $registration->secret->revealBase32();
$setupUri = $registration->uri;
```

The manual key and setup URI carry the same credential. Show them only to the intended user.
Keep the pending secret and profile in protected application storage, then verify the first
submitted code with that same key before enabling the credential. Calling `enroll()` again
would invalidate the relationship with the first QR image.

### Optional search domain

The SDK accepts `searchDomain: 'login.example.test'` as the last named argument
to `enroll()` or `createEnrollment()` on all six credential modules. Use a bare hostname
with at least two labels. Unicode names are converted to IDNA ASCII. URLs, credentials, ports,
IP addresses and empty strings raise `InvalidEnrollmentException`.

The SDK appends `&iex_domain=login.example.test` to the enrollment URI before rendering.
Anyone reading the QR can read the domain. iEX Authenticator 1.0 stores it separately
for local search and hides it from the code list. It carries no proof of site ownership
and grants no AutoFill permissions. Omit the argument or use `null` for the original format,
including when a client might reject an unknown parameter.

For an optional local PNG, install `bacon/bacon-qr-code:^3.1` and enable GD with PNG support,
Ctype and Iconv. Call `Authenticator::qr()->renderPng($setupUri)` to obtain image bytes.
A custom local renderer can be supplied as `Authenticator::qr(renderer: $renderer)`.
The built-in encoder loads only on the rendering path.

### Encrypted setup for iEX Authenticator 1.0

Call `Authenticator::encryptedEnrollment($registration, unixSeconds: $now)` with the
pending registration and trusted server time. Render `$packet->qr` locally. Deliver
`$packet->unlockKey()` separately over an authenticated channel. Keep both out of logs.
This opt-in format needs PHP Sodium. Other readers should receive the ordinary enrollment URI.

Require the first valid code and atomically consume the pending registration before
`$packet->expiresAt` (five minutes). Retire the pending secret on cancellation or timeout.
The offline client checks its clock. Anyone holding both values can still decrypt the
original secret later. See the [example](examples/encrypted-enrollment.php).

## Choose a profile

```php
use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;

$default = Authenticator::totp();
$compatible = Authenticator::totp(TotpProfile::compatible());

$issuerProfile = new TotpProfile(
    algorithm: HmacAlgorithm::Sha512,
    digits: 7,
    periodSeconds: 45,
);

$custom = Authenticator::totp($issuerProfile);
```

| Module | Digest | Digits | Period | Fresh key |
| --- | --- | ---: | ---: | ---: |
| `Authenticator::totp()` or `Authenticator::totp(TotpProfile::iex())` | SHA-256 | 8 | 30 s | 32 bytes, required |
| `Authenticator::totp(TotpProfile::compatible())` | SHA-1 | 6 | 30 s | 20 bytes |
| `Authenticator::totp($issuerProfile)` | SHA-1, SHA-256 or SHA-512 | 6–8 | 1–4,294,967,295 s | 20, 32 or 64 bytes |

Read `$default->profile()->digits` or `$default->profile()->periodSeconds` to inspect the
active settings before creating a credential. Keep the original settings for every existing
device. A verifier uses exactly one profile.
A compatible or custom TOTP import can retain a different valid key length.
A standard URI cannot express the additional iEX key policy.

## Import an existing registration

Use the selected module's `import($uri)` to restore the original key and check the settings.
This works on all six credential modules. A different protocol, conflicting settings or
an invalid key produce `InvalidEnrollmentException`.

```php
use IEXExchanger\Authenticator\Authenticator;

$totp = Authenticator::totp();
$registration = $totp->import($setupLink);
```

If the format is unknown, `Authenticator::enrollmentUris()->parse($setupLink)` reads the
declared profile. Inspect the returned settings and identity before trusting them.
`parseBatch($links)` accepts 1–64 registrations and rejects the entire list on any invalid
entry or duplicate normalized label. For Scan, compare `serviceId` with the application's
trusted service ID. For HOTP, retain the current counter separately from `initialCounter`.

## Verify a counter-based code

```php
use IEXExchanger\Authenticator\Authenticator;

$secret = Authenticator::secrets()->fromBytes('12345678901234567890');
$match = Authenticator::hotp()->verify(
    secret: $secret,
    code: '254676',
    expectedCounter: 3,
    lookAhead: 2,
);

if ($match !== null) {
    $nextCounter = $match->nextCounter; // 6, because the match was at 5.
}
```

The first counter defaults to zero. `lookAhead` defaults to zero and allows up to ten
additional positions. On a unique match, atomically replace the expected counter with
`nextCounter`. Rejection returns `null` and leaves the application state unchanged.

## OCRA and iEX Scan

- `Authenticator::ocra()->verify()` compares a six-digit answer to the original eight-digit question. Retain both as strings. The application sets the question's lifetime.
- `Authenticator::scan()` prepares payments, withdrawals, payout destination changes, security changes and role changes. Retain the exact bytes from `revealPayload()` along with the pending operation. Preserve decimal precision and the original service ID.
- `$scan->verify()` checks the issued bytes, trusted service ID, submitted response and current Unix time. The deadline is exclusive. Both challenge verifiers return a boolean. The host decides whether to consume the challenge and authorize the operation.

## Operations by public method

All credential modules offer `profile()`, `generateSecret()`, `enroll()` and `import()`.
Only use `generateSecret()` when a standalone key is needed.

| Entry point | Operations | Example |
| --- | --- | --- |
| `Authenticator::totp()` | `generate()` returns a code and its interval. `verify()` returns a match or `null`. | [TOTP](examples/verify-totp.php) |
| `Authenticator::hotp()` | `generate()` returns a code at a counter. `verify()` returns both positions or `null`. | [HOTP](examples/verify-hotp.php) |
| `Authenticator::mixedCodes()` and `letterCodes()` | Timed generation and verification for 6–8 symbols, preserving case. | [Text formats](examples/verify-text-codes.php) |
| `Authenticator::ocra()` | `verify()` for OCRA QN08. | [OCRA](examples/verify-ocra-response.php) |
| `Authenticator::scan()` | Five typed challenge constructors and `verify()`. | [Issue](examples/create-scan-challenge.php) · [Verify](examples/verify-scan-response.php) |
| `Authenticator::secrets()` | `fromBase32()` or `fromBytes()` with an explicit input format. | [Key import](examples/verify-totp.php) |
| `Authenticator::enrollmentUris()` | `parse()` and `parseBatch()` for general imports. | [Profile-specific import](examples/parse-enrollment-uri.php) |
| `Authenticator::recoveryCodes()` | `generate()` returns 1–100 backup codes, default 10. The caller manages redemption. | [Recovery](examples/generate-recovery-codes.php) |
| `Authenticator::qr()` | `renderPng()` accepts an enrollment URI or a Scan challenge. | [Local PNG](examples/render-qr-code.php) |

Malformed OTP input returns `null`. An invalid challenge response returns `false`.
Incorrect configuration or unsupported data can raise a typed [SDK exception](ARCHITECTURE.md#results-and-exceptions).
Keep credentials, QR images and submitted values out of logs.

## Development checks

```sh
composer install
composer check-platform-reqs
composer check
```

`composer check` validates the manifest, runs PHPUnit, PHPStan at level `max`, Pint in check
mode and all eleven examples, then builds and verifies the [production archive](#production-archive).
The test suite uses public RFC and synthetic iEX [fixtures](tests/Fixtures/README.md) and
runs independently of the mobile checkout.

For a separate production-only install, run `composer install --no-dev` followed by `php tests/Consumer/without-qr.php` in a clean source checkout. This checks the optional dependency boundary. With Xdebug enabled, run `XDEBUG_MODE=coverage php vendor/bin/phpunit --coverage-text --only-summary-for-coverage-text` to collect line, method and class coverage.
