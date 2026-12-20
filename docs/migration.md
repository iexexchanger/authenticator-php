# Migrating to v1.0.0

From v0.2.0, existing calls remain valid. The new optional trailing searchDomain
argument accepts a hostname and is omitted by default. The encrypted enrollment
method requires PHP Sodium. Offer it only to clients supporting IEXSETUP1.

## Upgrading from v0.1.0

[Install v1.0.0](../README.md#install-from-github) in the application that uses the SDK.
Applications can migrate one credential type at a time. The original call forms
are still available.

## Keep the original credential

An API migration requires no new registration. Keep the original key, issuer, algorithm,
width, period, last accepted step or current counter. Keep the previous policy for that
credential. The absence of an explicit profile selects the iEX preset, which requires
an exact 32-byte key. A six-digit SHA-1 credential still needs the compatible profile.

```php
use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\TotpProfile;

$totp = Authenticator::totp(TotpProfile::compatible());
$secret = Authenticator::secrets()->fromBase32($storedBase32);

$match = $totp->verify(
    secret: $secret,
    code: $submittedCode,
    unixSeconds: $unixSeconds,
    lastAcceptedStep: $lastAcceptedStep,
);

if ($match === null) {
    return null;
}

return $match->matchedStep;
```

Here the application supplies the four input variables. A returned step remains a candidate
until the host accepts it once. The return type, step indexing and expiry semantics are unchanged.

## Replace construction and selection

| Existing code | Preferred code |
| --- | --- |
| `$sdk = new Authenticator()` followed by `$sdk->totp()->iex()` | `Authenticator::totp()` |
| `$sdk->totp()->compatible()` | `Authenticator::totp(TotpProfile::compatible())` |
| `$sdk->totp()->custom($algorithm, $digits, $periodSeconds)` | `Authenticator::totp(new TotpProfile($algorithm, $digits, $periodSeconds))` |
| `$sdk->hotp(digits: 7)` | `Authenticator::hotp(digits: 7)` |
| `$sdk->mixedCodes(length: 6)` | `Authenticator::mixedCodes(length: 6)` |
| `$sdk->letterCodes(length: 8)` | `Authenticator::letterCodes(length: 8)` |
| `$sdk->ocra()` or `$sdk->scan()` | `Authenticator::ocra()` or `Authenticator::scan()` |
| `$sdk->secrets()` | `Authenticator::secrets()` |
| `$sdk->enrollmentUris()` | `Authenticator::enrollmentUris()` |
| `$sdk->recoveryCodes()` | `Authenticator::recoveryCodes()` |
| `$sdk->qrCodes()` with the built-in backend | `Authenticator::qr()` |
| `(new Authenticator(qrCodeRenderer: $renderer))->qrCodes()` | `Authenticator::qr(renderer: $renderer)` |

An injected renderer belongs to its original instance. If migrating that code, pass the same
trusted renderer explicitly. Calling `Authenticator::qr()` without arguments selects the built-in
backend independently of any existing instance.

## Replace operations on a module

Use `$module->profile()` to inspect the active settings before issuing a key.
The method returns the immutable profile used by the module for all its operations.

| Existing method | Preferred method | Result |
| --- | --- | --- |
| `createEnrollment(...)` | `enroll(...)` | A fresh `Enrollment`. New HOTP calls may omit `initialCounter` to start at zero. |
| `parseIexTotp($uri)` on the parser | `Authenticator::totp()->import($uri)` | Existing registration under the strict iEX policy. |
| `codeAt($secret, $unixSeconds)` | `generate($secret, $unixSeconds)` | `TimedCode` with an exclusive end time. |
| `codeForCounter($secret, $counter)` | `generate($secret, $counter)` | `OneTimeCode` preserving leading zeros. |
| `matchCode(submittedCode: ...)` | `verify(code: ...)` | `TimeStepMatch` or `CounterMatch` on success, `null` on rejection. |
| `verifyResponse(submittedResponse: ...)` | `verify(response: ...)` | Boolean comparison for OCRA and Scan. |

The other argument names stay the same. The Scan operation constructors, `generateSecret()`,
explicit key import methods and value accessors keep their names.

For a known profile, `$module->import($uri)` now checks the protocol and settings against that
module. General `parse($uri)` still accepts any supported profile and preserves the declared
settings. Use the general parser for heterogeneous imports and validate the intended identity
in application code. The imported HOTP starting counter is independent of its current position.

## Compatibility details

- Calls through `new Authenticator()` still work in PHP 8.5. Reflection now reports the stateless module accessors as static. The constructor and `qrCodes()` retain their instance semantics.
- `Authenticator::totp()` now returns a `Totp`. This type extends `TotpFactory` to preserve existing type declarations and the three original selectors. Code comparing exact class names should use `instanceof` instead.
- The optional `profile` argument on `totp()` and `expectedProfile` argument on `parse()` leave the original zero- and one-argument calls valid. Code that checks exact method arity may need to allow these optional arguments.
- The original `TimeBasedCodeVerifier` and `CounterBasedCodeVerifier` interfaces retain `matchCode()`. Existing adapters and mocks do not need to implement a new method. Call `verify()` when using a concrete module.
- Verification results, wire formats and exception families remain unchanged. The SDK never stores or advances a credential. Test the migration locally with `composer check`.

See the [module tests](../tests/Contract/ModuleApiTest.php), [named arguments](../tests/Contract/NamedArgumentsTest.php)
and [executable examples](../examples/README.md).
