# Executable examples

Run these commands from the root of a checkout of the [PHP SDK](../README.md).
The scripts use public reference vectors and disposable local data.
They require no account, database, authenticator device or live service.

```sh
composer install
composer examples
```

Each script starts at `Authenticator::` and selects a module. The issuance example calls
`enroll()` once. The import example restores that registration through `import()`.
Code verification uses fixed inputs so you can repeat a check without a clock or device.

To run a single example, pass its file name to PHP.

```sh
php examples/verify-totp.php
```

| File | What it demonstrates |
| --- | --- |
| [create-enrollment.php](create-enrollment.php) | Create an iEX TOTP registration and get its setup URI and manual key. |
| [parse-enrollment-uri.php](parse-enrollment-uri.php) | Import a registration with the strict iEX profile and verify the account label. |
| [render-qr-code.php](render-qr-code.php) | Render an enrollment URI as a PNG in memory. |
| [verify-totp.php](verify-totp.php) | Check a time-based code at a fixed Unix second and read the matched step. |
| [verify-hotp.php](verify-hotp.php) | Find a match ahead of the expected counter and read the next counter. |
| [verify-text-codes.php](verify-text-codes.php) | Verify the iEX mixed and uppercase letter formats. |
| [verify-ocra-response.php](verify-ocra-response.php) | Preserve leading zeros in an eight-digit OCRA question. |
| [create-scan-challenge.php](create-scan-challenge.php) | Issue a payment challenge while preserving the amount's decimal precision. |
| [verify-scan-response.php](verify-scan-response.php) | Check a reference response against the original payload, service ID and deadline. |
| [encrypted-enrollment.php](encrypted-enrollment.php) | Create an encrypted setup image and keep the key separate. Requires PHP Sodium. |
| [generate-recovery-codes.php](generate-recovery-codes.php) | Generate ten recovery codes and print only the count. |

The two Scan scripts run independently. Issuing a challenge generates a new nonce.
The verification script uses a fixed request with its known response. Neither script
executes a payment.

The PNG script needs `bacon/bacon-qr-code`, GD with PNG support, Ctype and Iconv.
A development install includes the encoder. The remaining nine scripts run with
the core dependencies alone.
