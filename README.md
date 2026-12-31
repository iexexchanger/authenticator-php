# iEX Authenticator for PHP

**iEX Authenticator** is a mobile app for two-factor authentication (2FA). Users can generate one-time sign-in codes and approve payments on their phones, even offline. No iEX account is required.

The **PHP SDK** lets your website or API pair a phone with a user account and verify codes on your own server. The SDK makes no network requests.

| Use case | What the user does | What your PHP application does |
| --- | --- | --- |
| [Set up two-factor authentication](#enroll-a-device) | Scans a setup QR code and enters the first code on your site. | Creates a key for the device and verifies the first code before enabling 2FA. |
| [Sign in](#check-a-code) | Enters a password, then the one-time code from the app. | Checks the code against the registered key and records its use before starting a session. |
| [Approve a payment](#approve-an-operation) | Scans a payment QR code with iEX Scan, reviews the amount and recipient, then enters the approval code on your site. | Verifies the approval code against that exact payment and accepts it only once. |

## Install

```sh
composer require iexexchanger/authenticator-php
```

## Check a code

This example verifies a time-based one-time password (TOTP). With the default settings, the app shows a new code every 30 seconds. The same `Authenticator` client handles [device setup](#enroll-a-device), [other code formats](#choose-a-verifier) and [transaction approvals](#approve-an-operation).

Save this example as `check.php` next to your project's `vendor/` directory and run `php check.php`. It uses a [public test key and code](https://www.rfc-editor.org/rfc/rfc6238#appendix-B) at a fixed time, so you can try it without a phone.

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

You should see `Matched step 1`. A step identifies the time interval that produced the code. With 30-second intervals, step zero covers seconds 0–29 and step one covers seconds 30–59.

### Use the result once

The SDK keeps no history between requests. If two requests arrive together, both can match the same code. Your application must let only one of them save the matched step and start a session.

1. After the password check, load the account's active device, protected key, saved settings, credential revision and last accepted step together.
2. Select the device's settings with `$auth->forProfile($profile)`. Pass the submitted code as a string to preserve leading zeros. Use whole Unix seconds from the server clock. Set `lastAcceptedStep` to `null` only if the device has no accepted step.
3. Reject a `null` result. On a match, save `matchedStep` only if the device still belongs to the account, remains active and has the same revision and last accepted step.
4. Require exactly one updated row. Start the session only after the transaction commits. If another request won the race or the write failed, refuse the attempt.

See the [PostgreSQL example](SECURITY.md#consume-a-match-once) for the conditional update, including the first use of a device.

## Enroll a device

Enrollment links a phone to an account. Your server creates a new key. The user scans a setup QR code or enters the key manually. The phone and server can then calculate the same codes independently.

Call `enroll()` once for each new credential on a device. If the user switches from scanning to manual entry, show the key from the same pending enrollment. Calling `enroll()` again creates a different key.

This example selects a six-digit TOTP profile and reads the setup link back to check its issuer and account label. The key and link stay in memory.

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

Reading the link back tests the setup format. To confirm that the user has set up the phone, ask for the first code it generates.

| Stage | What your application does |
| --- | --- |
| Issue | Authenticate the account owner. Save the protected key and profile with the account, a pending enrollment ID and a short expiry. |
| Present | Render `$pending->uri` locally or display `$pending->secret->revealBase32()` on the authenticated setup screen. Both reveal the same key. |
| Confirm | Check the first code against the pending key and the server clock before the enrollment expires. |
| Activate | In one transaction, mark the enrollment ID as used, save the first accepted step, activate the device and retire any credential it replaces. |

For an existing device, use `import()` with its saved profile. To inspect unfamiliar links, use `$auth->enrollment->parse($uri)` or `parseBatch($uris)`. Check the account and issuer independently. The optional `searchDomain` helps users find an entry on their phone and grants no access.

### Optional setup tools

| Goal | How to do it |
| --- | --- |
| Show a setup QR code | Run `composer require bacon/bacon-qr-code` and enable GD with PNG, Ctype and Iconv. Pass `$pending->uri` to `$auth->qr->renderPng()` to receive PNG bytes in memory. |
| Use your own QR renderer | Pass a trusted `QrCodeRenderer` through `new Configuration(qrRenderer: $renderer)` when constructing the client. The renderer receives the setup key. |
| Protect the setup QR code | Enable Sodium. Call `$packet = $auth->enrollment->encrypt($pending, $issuedAt)`. Render `$packet->qr` and deliver `$packet->unlockKey()` through a separate authenticated channel. |
| Help users regain access if they lose a phone | Generate recovery codes with `$auth->recovery->generate()`. Show the batch once, protect the verification data and mark each code as used atomically. Revoke the old batch when replacing it. |

Encrypted setup has a five-minute confirmation window. Reject confirmation at or after `$packet->expiresAt`. Anyone with both pieces can still recover the setup link offline. Keep setup images, links, keys and recovery codes out of logs, caches and analytics.

## Choose a verifier

Start with `$auth->totp` for sign-in or `$auth->scan` for payment review. Each uses its own key.

A profile describes how the phone generates codes. For an existing credential, select its saved profile with `$auth->forProfile($profile)`.

| Method | What the user sees | What the SDK returns on success | What to save or update |
| --- | --- | --- | --- |
| `$auth->totp` | Digits that change with time | `matchedStep` and `offsetSteps` | The matched step |
| `$auth->mixed` | A timed code with letters and digits | `matchedStep` and `offsetSteps` | The matched step |
| `$auth->letters` | A timed code with uppercase letters | `matchedStep` and `offsetSteps` | The matched step |
| `$auth->hotp` | A new numeric code on request | `matchedCounter` and `nextCounter` | `nextCounter` as the next expected position |
| `$auth->ocra` | A numeric question to enter in the app | `true` | Mark the question as used |
| `$auth->scan` | The details of a specific operation | `true` | Mark that operation as approved once |

The default iEX TOTP profile uses SHA-256, eight digits, a 30-second period and a 32-byte key. `TotpProfile::compatible()` selects SHA-1, six digits and the same period. Store the original profile with every device because a setup link cannot express every key requirement.

### Recover a counter that moved ahead

A counter-based one-time password (HOTP) advances whenever the user requests a code. If they skip two codes, the server might still expect counter 3 while the device has reached 5. This [HOTP example](https://www.rfc-editor.org/rfc/rfc4226#appendix-D) checks positions 3, 4 and 5.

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

Save `nextCounter` (6) only if the same credential still expects 3. Advancing from 3 to 4 would leave the accepted position available again. An ambiguous match returns `null`. Keep the search window small and rate-limit attempts.

## Approve an operation

### Review a payment with iEX Scan

A TOTP code depends on the time and the device key. With **iEX Scan**, the phone generates a response for one specific request. For example, a customer paying **45.12 USD to A-24** can check both the amount and the recipient on their phone before confirming.

1. **Pair the device once.** Call `$auth->scan->enroll(serviceId: $serviceId)` with your service identifier. Scan uses a separate key from the one used for sign-in.
2. **Prepare the payment.** Pass a `ScanContext` (service ID, server time and expiry), the amount as a decimal string, the asset and the recipient to `$auth->scan->forPayment()`. Save the exact payload with the pending payment, account and deadline. Display that payload as a QR code.
3. **Ask the user to review it.** The phone displays the payment details. After confirmation, the app generates an eight-digit response that the user enters on your site.
4. **Verify the original request.** Pass the device key, saved payload, enrolled service ID, response and current server time to `$auth->scan->verify()`. If the amount or recipient changes, cancel the pending request and ask the user to review a new one.

The setup QR code contains a secret. The payment QR code contains the details to review. Keep the original payment payload exactly as issued, including the decimal precision.

See how to [create a payment request](https://github.com/iexexchanger/authenticator-php/blob/HEAD/examples/create-scan-challenge.php) and [verify a withdrawal response](https://github.com/iexexchanger/authenticator-php/blob/HEAD/examples/verify-scan-response.php). The [operation guide](ARCHITECTURE.md#challenges) also covers payout destinations, security settings and role changes.

### Answer a numeric challenge with OCRA

Use OCRA when your site displays an eight-digit question and the user types it into the app to get a six-digit answer. The answer covers the question alone. Your server associates that question with the intended action.

Keep all eight digits, including leading zeros. This [public OCRA example](https://www.rfc-editor.org/rfc/rfc6287#appendix-C) checks the answer.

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

For both Scan and OCRA, your server decides whether to execute the operation. Recheck the owner, expiry and unused status in the same transaction that records approval. See [how to accept a response once](SECURITY.md#consume-a-match-once).

## Handle failures

| Outcome | Recommended action |
| --- | --- |
| `null` from a timed or counter verifier | Refuse the submission. Keep the stored step or counter unchanged. |
| `false` from OCRA or Scan | Refuse the operation. Always verify the response on the server. |
| `AuthenticatorException` | Stop the operation. Handle invalid inputs, configuration and provider failures at the application boundary. Log a safe error category and correlation ID. |
| A match followed by a failed commit | Withhold access. Reload the device or pending operation before deciding whether the user can try again. |

## Examples and further reading

The [PHP examples](https://github.com/iexexchanger/authenticator-php/tree/HEAD/examples) cover enrollment, sign-in, recovery and approvals. Each runs independently with test data.

- [Architecture](ARCHITECTURE.md) explains how the client selects a profile and processes a sign-in.
- [Security](SECURITY.md) covers key storage, rate limits and concurrent requests.
- [Changelog](CHANGELOG.md) lists changes to the SDK.

To run the tests and examples from a source checkout, use `composer install` followed by `composer check`.

## License

[MIT](LICENSE) © 2027 iEXExchanger
