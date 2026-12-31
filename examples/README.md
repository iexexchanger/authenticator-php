# iEX Authenticator examples for PHP

Start with [TOTP verification](verify-totp.php). The same code matches once and
then fails when the example supplies the updated acceptance history. The SDK
receives that history from the caller on every check.

## Run from a source checkout

Use Composer and 64-bit PHP with the [required extensions](../composer.json).
The PNG examples need GD with PNG support, Ctype, Iconv and the development
QR encoder. Encrypted setup also needs Sodium.

```sh
composer install
php examples/verify-totp.php
composer examples
```

Each script runs independently with a public [reference value](../tests/Fixtures/README.md)
or a disposable local registration. The scripts print outcomes and keep keys,
submitted codes, setup links and images out of the output.

## Set up a device

| Example | What to look for |
| --- | --- |
| [Confirm a registration](create-enrollment.php) | Issue one pending key, simulate manual entry and verify the first code with `$auth->totp`. |
| [Import a setup link](parse-enrollment-uri.php) | Use `forProfile` to restore a six-digit TOTP device, check its label and read a mixed batch. |
| [Display a QR](render-qr-code.php) | Give the protected URI directly to the local renderer and keep the PNG in memory. |
| [Protect the setup image](encrypted-enrollment.php) | Prepare an encrypted QR and a separate unlock key for a five-minute confirmation window. |
| [Issue recovery codes](generate-recovery-codes.php) | Request one replacement batch and inspect its size without displaying the values. |

The enrollment simulation combines both sides in one process. In an application,
the device generates the first code. The service verifies the submitted code
against the pending key and records the accepted step when it activates the device.

## Check a sign-in

| Example | What to look for |
| --- | --- |
| [TOTP](verify-totp.php) | Keep step zero as valid history and pass the accepted step into a later check. |
| [HOTP](verify-hotp.php) | Start at counter 3, find a match at 5 and advance to 6. |
| [Text codes](verify-text-codes.php) | Give a handler only the selected verifier for a six-symbol mixed or letters profile. |
| [OCRA](verify-ocra-response.php) | Preserve all eight characters of the original question, including leading zeros. |

Enforce attempt limits and commit each successful acceptance atomically in
the host application. The [security guide](../SECURITY.md) explains how to
handle concurrent attempts and protect credentials.

## Review a Scan operation

[Issue a payment](create-scan-challenge.php) to see how the exact decimal amount
and a fresh nonce become part of the pending request. Keep the original bytes
with the operation.

[Verify a withdrawal](verify-scan-response.php) with a separate public fixture.
Its known response matches at second 159 and fails at the exclusive deadline
of 160. Neither example moves funds.
