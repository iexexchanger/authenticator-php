# iEX Authenticator PHP SDK

Add authenticator sign-in, device enrollment and operation approvals to a PHP application. One `Authenticator` client exposes six credential types. Verification runs locally, so a sign-in needs no network call to iEX.

[Install](#install) · [Check a code](#check-a-code) · [Enroll a device](#enroll-a-device) · [Choose a verifier](#choose-a-verifier) · [Approve an operation](#approve-an-operation) · [Examples](https://github.com/iexexchanger/authenticator-php/tree/HEAD/examples)

## Install

Run these commands from your application directory with an SSH key that has read access to the private repository.

```sh
composer config repositories.iex-authenticator git git@github.com:iexexchanger/authenticator-php.git
composer require iexexchanger/authenticator-php
composer check-platform-reqs
```

The core requires 64-bit PHP with Hash, Intl, PCRE and Random. Composer checks the [runtime requirements](composer.json) and installs the Base32 codec. Add the [optional setup tools](#optional-setup-tools) only if your application renders images or encrypts enrollment data.

**Using the ZIP instead?** Download `authenticator-php.zip` and its checksum from [GitHub Releases](https://github.com/iexexchanger/authenticator-php/releases/latest). Verify the archive before extracting it into an empty directory.

```sh
shasum -a 256 -c authenticator-php.zip.sha256
unzip authenticator-php.zip -d authenticator-php
cd authenticator-php
composer install --no-dev --optimize-autoloader
```

## Check a code

Save this example as `check.php` beside `vendor/` and run `php check.php`. It uses a public [TOTP test vector](https://www.rfc-editor.org/rfc/rfc6238#appendix-B) and a fixed clock, so you can verify the installation without enrolling a phone.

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

echo "Matched step {$match->matchedStep}", PHP_EOL;
```

The expected output is `Matched step 1`. At second 59 the device is in its second thirty-second interval. Counting starts at zero.

### Use the result once

**A match is a proposal to advance the device record.** Two requests can read the same saved step and both obtain a match. Only one may grant access.

1. Load the active device belonging to the authenticated account. Read the protected key, original profile, credential revision and last accepted step together.
2. Select `$auth->forProfile($profile)`. Pass the submitted code as a string to preserve leading zeros. Use whole Unix seconds from the server clock. Pass `null` only if the device has no accepted step.
3. Reject a missing match. Otherwise, write `matchedStep` only if the device is still active and both the revision and saved step are unchanged.
4. Require exactly one updated row. Grant access after the transaction commits. A lost race or failed write ends the attempt.

The [PostgreSQL example](SECURITY.md#consume-a-match-once) shows the conditional update, including the first use of a credential. The client retains no account or replay history between requests.

## Enroll a device

Call `enroll()` once per device. It creates a fresh secret and a setup URI for the same credential. If the user switches from scanning to manual entry, reuse the pending enrollment. A second call creates a different key.

The example chooses a six-digit TOTP profile and checks that a setup link imports under the same policy. It keeps the key and URI in memory.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\TotpProfile;

require __DIR__ . '/vendor/autoload.php';

$auth = new Authenticator();
$totp = $auth->forProfile(TotpProfile::compatible());

$pending = $totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
    searchDomain: 'login.example.test',
);

$imported = $totp->import($pending->uri->reveal());

if ($imported->issuer !== $pending->issuer || $imported->accountName !== $pending->accountName) {
    throw new RuntimeException('The enrollment identity changed during import.');
}
```

In a real setup flow, keep the registration pending until the device proves possession.

| Stage | Application responsibility |
| --- | --- |
| Issue | Authenticate the owner. Store the protected secret and profile with the intended account, a pending identifier and a short expiry. |
| Present | Render `$pending->uri` locally or show `$pending->secret->revealBase32()` on the authenticated setup screen. Both disclose the same credential. |
| Confirm | Ask for the first code from the device. Verify it against the pending key and the server clock before expiry. |
| Activate | Consume the pending identifier, save the first accepted step and activate the device in one transaction. Retire any credential being replaced. |

For an existing registration, use the trusted profile's `import()` method. To inspect unfamiliar links, use `$auth->enrollment->parse($uri)` or `parseBatch($uris)`. Check the account and issuer separately. The optional `searchDomain` helps users find an entry on their phone and carries no authorization.

### Optional setup tools

| Capability | How to use it |
| --- | --- |
| Local QR image | Run `composer require bacon/bacon-qr-code` and enable GD with PNG, Ctype and Iconv. Pass `$pending->uri` to `$auth->qr->renderPng()` to receive PNG bytes in memory. |
| Custom renderer | Pass a trusted `QrCodeRenderer` through `new Configuration(qrRenderer: $renderer)` when constructing the client. The renderer receives sensitive material. |
| Encrypted enrollment | Enable Sodium. Use `$packet = $auth->enrollment->encrypt($pending, $issuedAt)`. Render `$packet->qr` and deliver `$packet->unlockKey()` through a separate authenticated channel. |
| Recovery codes | Call `$auth->recovery->generate()` to issue a batch. Show it once, protect the verification data and consume each code atomically. Revoke the old batch when replacing it. |

Encrypted setup has a five-minute confirmation window. Reject confirmation at or after `$packet->expiresAt`. Anyone who obtains both pieces can still recover the setup URI offline. Keep setup images, links, keys and recovery values out of logs, caches and analytics.

## Choose a verifier

Use a named resource for the configured issuance defaults. To verify an existing device, select its saved policy with `$auth->forProfile($profile)`. That selection leaves other devices and the client's defaults unchanged.

| Resource | Credential | Successful result | State to consume |
| --- | --- | --- | --- |
| `$auth->totp` | Time-based digits | `matchedStep` and `offsetSteps` | The matched step |
| `$auth->mixed` | Time-based letters and digits | `matchedStep` and `offsetSteps` | The matched step |
| `$auth->letters` | Time-based uppercase letters | `matchedStep` and `offsetSteps` | The matched step |
| `$auth->hotp` | Counter-based digits | `matchedCounter` and `nextCounter` | Replace the stored expectation with `nextCounter` |
| `$auth->ocra` | Answer to a numeric question | `true` | The pending question |
| `$auth->scan` | Approval of an exact operation | `true` | The pending operation |

The default iEX TOTP profile uses SHA-256, eight digits, a thirty-second period and a 32-byte key. `TotpProfile::compatible()` selects SHA-1, six digits and the same period. Store the original policy with every device. A setup URI alone cannot express every key requirement.

### Recover a counter that moved ahead

A user may press a token button without submitting the result. In this [HOTP test vector](https://www.rfc-editor.org/rfc/rfc4226#appendix-D), the server expects counter 3 and the token has reached 5. A look-ahead of two examines positions 3, 4 and 5.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require __DIR__ . '/vendor/autoload.php';

$auth = new Authenticator();
$match = $auth->hotp->verify(
    secret: $auth->secrets->fromBytes('12345678901234567890'),
    code: '254676',
    expectedCounter: 3,
    lookAhead: 2,
);

if ($match === null || $match->matchedCounter !== 5 || $match->nextCounter !== 6) {
    throw new RuntimeException('Unexpected counter transition.');
}
```

Write 6 only while the same credential still expects 3. Incrementing the old expectation by one would leave the accepted position available again. An ambiguous match returns `null`. Keep the search window small and rate-limit attempts.

## Approve an operation

Use OCRA when the device answers a stored question. Keep all eight question digits, including leading zeros. This [public OCRA example](https://www.rfc-editor.org/rfc/rfc6287#appendix-C) checks the answer without executing an operation.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require __DIR__ . '/vendor/autoload.php';

$auth = new Authenticator();
$matches = $auth->ocra->verify(
    secret: $auth->secrets->fromBytes('12345678901234567890'),
    question: '00000000',
    response: '237653',
);

if (!$matches) {
    throw new RuntimeException('The reference answer did not match.');
}
```

Use Scan when the user must review the operation itself. For example, `$auth->scan->forPayment()` prepares a payment challenge. Store its original bytes, the intended operation, owner and deadline. At verification, pass the saved bytes and the service ID from the trusted registration. Reconstructing the payload from form fields can change the exact amount or destination.

For both flows, recheck the owner, expiry and unused state when committing the operation. See the [challenge guide](ARCHITECTURE.md#challenges) for the supported actions.

## Handle failures

| Outcome | Recommended action |
| --- | --- |
| `null` from a timed or counter verifier | Refuse the submission. Keep the stored position unchanged. |
| `false` from OCRA or Scan | Refuse the operation. Never execute it on the strength of a client-supplied result. |
| `AuthenticatorException` | Stop the operation. Handle invalid inputs, configuration and provider failures at the application boundary. Log a safe error category and correlation ID. |
| A match followed by a failed commit | Withhold access. Reload authoritative state before deciding whether the user can try again. |

## Work with the source

The [example directory](https://github.com/iexexchanger/authenticator-php/tree/HEAD/examples) contains standalone programs for enrollment, verification, recovery and approvals. From a source checkout, run the full suite and build the distribution archive.

```sh
composer install
composer check
```

The suite runs PHPUnit, PHPStan, Pint, the example programs and every PHP block in this guide. It also verifies the contents of `dist/authenticator-php.zip`.

[Architecture and extension points](ARCHITECTURE.md) · [Credential handling and concurrency](SECURITY.md) · [Change history](CHANGELOG.md)
