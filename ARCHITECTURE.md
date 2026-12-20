# iEX Authenticator for PHP 8.5

[Getting started](README.md) · [Security boundaries](SECURITY.md) · [Fixture provenance](tests/Fixtures/README.md) · [Changes](CHANGELOG.md)

This document describes the PHP implementation and its supported interfaces. Numeric and text calculations share the time and counter semantics of the iEX device core. The PHP package has no runtime dependency on the mobile application or a Rust toolchain.

## 1. One entry point

`iexexchanger/authenticator-php` has a single Composer manifest. The PSR-4 prefix
`IEXExchanger\Authenticator\` maps to `src/`. Application code chooses a module, then calls
operations on that module. The application can construct the module once and inject it into a handler.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\TotpProfile;

$totp = Authenticator::totp();
$compatible = Authenticator::totp(TotpProfile::compatible());
$counter = Authenticator::hotp(digits: 7);
```

### Module construction

The static methods are named constructors for independent, immutable modules. There is no static
registry or default service container. A module binds only its settings. Secrets, user input, time,
previously accepted steps, counters and operation payloads are arguments to individual calls.

```text
Authenticator
    totp(?TotpProfile $profile = null): Totp
    hotp(int $digits = 6): Hotp
    mixedCodes(int $length = 8): MixedCodes
    letterCodes(int $length = 8): LetterCodes
    ocra(): Ocra
    scan(): Scan
    secrets(): SecretFactory
    enrollmentUris(): EnrollmentUriParser
    recoveryCodes(): RecoveryCodeGenerator
    qr(?QrCodeRenderer $renderer = null): QrCodeRenderer
```

The public methods use explicit signatures so named arguments, result types and exception
contracts are visible to the IDE. The [migration guide](docs/migration.md) lists the original
instance, selector and verifier calls that remain available.

### Profile selection

The default `Totp` module uses `TotpProfile::iex()`. A compatible profile or an explicit
`TotpProfile` can be selected when constructing a separate module. No method tries a second
profile, infers settings from the code width or samples a system clock.

| Method | Profile encoded at enrollment | New secret | Output |
| --- | --- | ---: | --- |
| `totp()` | `otpauth://totp`, SHA-256, 30 s | 32 bytes | 8 digits |
| `totp(TotpProfile::compatible())` | `otpauth://totp`, SHA-1, 30 s | 20 bytes | 6 digits |
| `totp($issuerProfile)` | `otpauth://totp`, explicit HMAC and period | 20, 32 or 64 bytes | 6, 7 or 8 digits |
| `hotp()` | `otpauth://hotp`, SHA-1, explicit initial counter | 20 bytes | 6, 7 or 8 digits |
| `mixedCodes()` | `iexauth://mixed-v1`, SHA-256, 30 s | 32 bytes | 6, 7 or 8 letters and digits |
| `letterCodes()` | `iexauth://letters-v1`, SHA-256, 30 s | 32 bytes | 6, 7 or 8 uppercase letters |
| `ocra()` | `iexauth://ocra-qn08` | 20 bytes | 6 digits for an 8-digit question |
| `scan()` | `iexauth://scan-v1` | 32 bytes | 8 digits for an issued operation |

`TotpProfile::matchesIexParameters()` compares the digest, width and period. It does not inspect the key or establish the issuer. Use `Authenticator::totp()->import($uri)` to enforce the iEX key policy during import.

`HmacAlgorithm` has cases `Sha1`, `Sha256` and `Sha512`. The custom period is 1–4,294,967,295 seconds. The default profiles are pinned to their protocol versions. Adding a new protocol must preserve previously issued credentials. A future version needs explicit selection and dedicated compatibility fixtures.

## 2. Enrollment

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

$totp = Authenticator::totp();

$enrollment = $totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

$secret = $enrollment->secret;
$uri = $enrollment->uri;
```

`enroll()` creates fresh setup data. Calling it again produces a different secret. The host determines when the setup is confirmed. For an existing credential, import its secret and select the same profile.

```text
Totp, MixedCodes, LetterCodes, Ocra
    enroll(string $issuer, string $accountName, ?string $searchDomain = null): Enrollment

Hotp
    enroll(string $issuer, string $accountName, int $initialCounter = 0, ?string $searchDomain = null): Enrollment

Scan
    enroll(string $serviceId, ?string $searchDomain = null): Enrollment

All six credential modules
    profile(): TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile
    generateSecret(): SharedSecret
    import(string $uri): Enrollment

SecretFactory
    fromBase32(string $base32): SharedSecret
    fromBytes(string $bytes): SharedSecret

EnrollmentUriParser
    parse(
        string $uri,
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile|null $expectedProfile = null,
    ): Enrollment
    parseIexTotp(string $uri): Enrollment
    parseBatch(array $uris): array
```

- `profile()` returns the immutable settings for a module without generating a credential. Each concrete module declares the specific profile type it returns. The internal `ProvisionsCredentials` trait uses this same profile for issuance and import.
- `generateSecret()` issues an independent key without creating a setup link. `enroll()` already includes this step. `SecretLengthPolicy` defines issuance sizes and enforces fixed lengths consistently during enrollment, import and calculation.
- Encrypted enrollment uses a new random 32-byte key for each call. The ASCII header IEXSETUP1 followed by a colon, positive decimal Unix seconds and a colon is authenticated as written. Append unpadded base64url of the random 24-byte nonce and XChaCha20-Poly1305 ciphertext with its 16-byte tag. The plaintext is the original URI. The complete QR is limited to 2,331 bytes. The separate base64url key is 43 characters. Reject future dates and ages of 300 seconds or more. The application enforces single use.
- Optional `searchDomain` is a local search hint. A non-null value adds one `iex_domain` field to the enrollment URI. The reader decodes it once and validates the same hostname grammar as the writer. Convert Unicode names using nontransitional UTS #46. Require at most 253 ASCII bytes and two or more labels of 1–63 letters, digits or internal hyphens. The last label must consist of letters or start with `xn--`. Store lowercase. The field never contributes to identity, duplicate detection, verification or a Scan challenge.
- `Enrollment` exposes read-only `secret`, `uri`, `profile` and the relevant label information. A standard label carries an issuer and account name. HOTP preserves the initial counter. Scan uses an exact service ID and prohibits an issuer.
- `SharedSecret::revealBase32()` provides the manual entry key. `SharedSecret::revealBytes()` provides the original bytes. `EnrollmentUri::reveal()` exports the canonical setup link. Keep these values out of logs.
- `import()` passes the bound profile to `EnrollmentUriParser::parse()`. The parser checks the protocol and the applicable public fields. It compares the algorithm, width and period for TOTP, the decimal width for HOTP, the format and length for text codes, or the exact version for challenges.
- A compatible URI retains the trusted profile so that any extra key constraint still applies. A mismatch raises `InvalidEnrollmentException`. Scan's service ID and any issuer or account binding must also be checked against the application's intended identity.
- `parse()` without an expected profile reads the encoded settings. Both paths decode the original key once and construct the same immutable `Enrollment` type. `parseIexTotp()` remains a compatibility entry to the strict TOTP path.
- `parseBatch()` accepts `list<string>` and returns `list<Enrollment>`. One invalid or duplicate normalized label fails the entire batch. Each URI can contain up to 8,192 bytes. The batch accepts 1–64 entries up to 256 KiB in total.

## 3. Calculation and verification

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

$totp = Authenticator::totp();

$secret = Authenticator::secrets()->fromBase32($base32Secret);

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

The host supplies the variables in this example. Pass `null` for `lastAcceptedStep` when no prior step is available. Step zero is a valid match. The routine returns the matched step to the caller. It makes no access decision.

```text
Totp, MixedCodes, LetterCodes
    generate(SharedSecret $secret, int $unixSeconds): TimedCode
    verify(
        SharedSecret $secret,
        string $code,
        int $unixSeconds,
        ?int $lastAcceptedStep = null,
        ?TimeStepWindow $window = null,
    ): ?TimeStepMatch

TimeStepWindow
    __construct(int $pastSteps = 0, int $futureSteps = 0)

Hotp
    generate(SharedSecret $secret, int $counter): OneTimeCode
    verify(
        SharedSecret $secret,
        string $code,
        int $expectedCounter,
        int $lookAhead = 0,
    ): ?CounterMatch
```

The concrete modules expose `verify()`. The original narrow verification contracts remain
available for components that accept only a comparison dependency. `Totp`, `MixedCodes` and
`LetterCodes` implement `TimeBasedCodeVerifier`. `Hotp` implements `CounterBasedCodeVerifier`.
Both interfaces retain `matchCode(submittedCode: ...)`. Their implementations delegate to
`verify()` with the same settings and return types. Third-party implementations need no new method.

| Result | Fields and meaning |
| --- | --- |
| `TimedCode` | `code`, `timeStep`, `validFrom` and `expiresAt`. Times are Unix seconds with an inclusive start and exclusive end. |
| `OneTimeCode` | `reveal()` returns the fixed-width string with leading zeros. |
| `TimeStepMatch` | `matchedStep` and `offsetSteps`. The signed offset is the matched step minus the current step. |
| `CounterMatch` | `matchedCounter` and `nextCounter`. A match at 5 returns 5 and 6 even if the caller expected 3. |

Accept a maximum of two past and two future steps independently. A missing window checks only the current interval. Check the entire window. Reject collisions with already accepted steps. Otherwise report the highest eligible match. HOTP permits 0–10 additional counters. Reject multiple matching counters and guard the next-counter calculation against overflow.

A malformed submitted code or a mismatch returns `null`. Invalid configuration, out-of-range arithmetic and exhausted counters raise typed exceptions. No result consumes a code. Two simultaneous calls can return the same match. The host owns one-time acceptance and attempt limits.

## 4. Challenge responses, backup codes and QR rendering

```text
Ocra
    verify(
        SharedSecret $secret,
        string $question,
        string $response,
    ): bool

Scan
    forPayment(ScanContext $context, string $amount, string $asset, string $recipient): ScanChallenge
    forWithdrawal(ScanContext $context, string $amount, string $asset, string $destination): ScanChallenge
    forPayoutDestinationChange(ScanContext $context, DestinationType $type, string $destination): ScanChallenge
    forSecurityChange(ScanContext $context, SecurityAction $action, SecurityFeature $feature): ScanChallenge
    forRoleChange(ScanContext $context, RoleAction $action, AdminRole $role, string $userId): ScanChallenge
    verify(
        SharedSecret $secret,
        string $originalPayload,
        string $expectedServiceId,
        string $response,
        int $unixSeconds,
    ): bool

ScanContext
    __construct(string $serviceId, int $unixSeconds, int $expiresAt)

RecoveryCodeGenerator
    generate(int $count = 10): array

QrCodeRenderer
    renderPng(EnrollmentUri|ScanChallenge $payload): string
```

- OCRA checks the exact eight-digit question. The host associates it with an operation and controls its lifetime. Preserve leading zeros.
- Scan creates a fresh nonce when issuing each challenge. `ScanChallenge::revealPayload()` exports the original bytes. A payment uses `IEX-SIGN-1 / PAY`. Other actions use `IEX-SIGN-2` with `WITHDRAW`, `PAYOUT`, `SECURITY` or `ADMIN`. Decimal fields stay strings. Keep the original precision.
- `ScanContext` holds the trusted service ID, current Unix second and exclusive expiry for issuance. Valid remaining lifetime is 1–120 seconds. A later check uses the exact original payload and a fresh caller-supplied time. A response mismatch or an expired challenge returns `false`. A successful comparison has no side effects.
- The action enums map explicitly to the protocol fields. `DestinationType` covers IBAN and wallet. `SecurityAction` covers enable and disable. `SecurityFeature` covers MFA and passkey. `RoleAction` covers grant and revoke. `AdminRole` covers auditor and editor.
- `generate()` returns `list<RecoveryCode>`. The default is ten independent random 128-bit values. Each call accepts 1–100 codes and throws `InvalidRecoveryCodeCountException` outside that range. Individual values require explicit `reveal()`. Redemption is outside this package.
- `renderPng()` returns PNG bytes in memory. Treat them as sensitive. The renderer consumes a setup URI or an issued Scan challenge. A setup QR contains a secret. An operation QR contains the exact visible operation. Keep QR dependencies lazy. Report a missing renderer or insufficient capacity only on the rendering path. Never truncate a payload.

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;

$scan = Authenticator::scan();

$context = new ScanContext(
    serviceId: 'example.test',
    unixSeconds: $unixSeconds,
    expiresAt: $expiresAt,
);

$challenge = $scan->forPayment(
    context: $context,
    amount: '45.12',
    asset: 'USD',
    recipient: 'demo-recipient',
);

$png = Authenticator::qr()->renderPng($challenge);
```

Pass a trusted `QrCodeRenderer` to `Authenticator::qr(renderer: $renderer)`. The selection is
local to this call. The original constructor accepts a renderer for its own `qrCodes()` method.
The SDK never registers that object globally or loads the optional encoder during a comparison.

## 5. Package map

Each declared PHP type lives in a same-named file. The table of source paths below follows the PSR-4 mapping. The test directories are organized by the behavior they exercise.

```text
authenticator-php/
├── README.md
├── ARCHITECTURE.md
├── SECURITY.md
├── CHANGELOG.md
├── composer.json
├── phpunit.xml.dist
├── phpstan.neon.dist
├── pint.json
├── .editorconfig
├── .gitignore
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       └── ci.yml
├── docs/
│   ├── migration.md
│   └── quickstart.ru.md
├── src/
│   ├── Authenticator.php
│   ├── Otp/
│   │   ├── TotpFactory.php
│   │   ├── Totp.php
│   │   ├── Hotp.php
│   │   ├── MixedCodes.php
│   │   ├── LetterCodes.php
│   │   ├── OneTimeCode.php
│   │   └── TimedCode.php
│   ├── Profile/
│   │   ├── HmacAlgorithm.php
│   │   ├── TotpProfile.php
│   │   ├── HotpProfile.php
│   │   ├── MixedCodeProfile.php
│   │   ├── LetterCodeProfile.php
│   │   └── ChallengeProfile.php
│   ├── Verification/
│   │   ├── TimeBasedCodeVerifier.php
│   │   ├── CounterBasedCodeVerifier.php
│   │   ├── TimeStepWindow.php
│   │   ├── TimeStepMatch.php
│   │   └── CounterMatch.php
│   ├── Secret/
│   │   ├── SecretFactory.php
│   │   └── SharedSecret.php
│   ├── Enrollment/
│   │   ├── Enrollment.php
│   │   ├── EnrollmentUri.php
│   │   └── EnrollmentUriParser.php
│   ├── Challenge/
│   │   ├── Ocra.php
│   │   ├── Scan.php
│   │   ├── ScanContext.php
│   │   ├── ScanChallenge.php
│   │   ├── DestinationType.php
│   │   ├── SecurityAction.php
│   │   ├── SecurityFeature.php
│   │   ├── RoleAction.php
│   │   └── AdminRole.php
│   ├── Recovery/
│   │   ├── RecoveryCode.php
│   │   └── RecoveryCodeGenerator.php
│   ├── Plugins/
│   │   └── Qr/
│   │       ├── QrCodeRenderer.php
│   │       └── LocalPngRenderer.php
│   ├── Exception/
│   │   ├── AuthenticatorException.php
│   │   ├── CodeGenerationException.php
│   │   ├── InvalidRecoveryCodeCountException.php
│   │   ├── InvalidProfileException.php
│   │   ├── InvalidSecretException.php
│   │   ├── InvalidEnrollmentException.php
│   │   ├── InvalidChallengeException.php
│   │   ├── InvalidCounterException.php
│   │   ├── InvalidTimeException.php
│   │   ├── CounterExhaustedException.php
│   │   ├── TimeOverflowException.php
│   │   ├── QrRenderingException.php
│   │   ├── QrRendererUnavailableException.php
│   │   └── QrCapacityExceededException.php
│   └── Internal/
│       ├── RandomBytes.php
│       ├── RedactsSensitiveData.php
│       ├── SensitiveString.php
│       ├── Otp/
│       │   ├── CodeWidth.php
│       │   ├── HmacOtpCalculator.php
│       │   ├── TimeBasedCodes.php
│       │   ├── TimeStepCalculator.php
│       │   ├── MixedV1Calculator.php
│       │   └── LettersV1Calculator.php
│       ├── Verification/
│       │   ├── TimeStepMatcher.php
│       │   └── CounterMatcher.php
│       ├── Enrollment/
│       │   ├── ProvisionsCredentials.php
│       │   ├── EnrollmentFields.php
│       │   ├── EnrollmentUriEncoder.php
│       │   └── LabelNormalizer.php
│       ├── Secret/
│       │   ├── Base32Codec.php
│       │   └── SecretLengthPolicy.php
│       └── Challenge/
│           ├── OcraQn08Calculator.php
│           └── ScanPayloadCodec.php
├── examples/
│   ├── README.md
│   ├── create-enrollment.php
│   ├── verify-totp.php
│   ├── verify-hotp.php
│   ├── verify-text-codes.php
│   ├── parse-enrollment-uri.php
│   ├── verify-ocra-response.php
│   ├── create-scan-challenge.php
│   ├── verify-scan-response.php
│   ├── generate-recovery-codes.php
│   └── render-qr-code.php
└── tests/
    ├── Consumer/
    │   ├── check-archive.php
    │   └── without-qr.php
    ├── Contract/
    │   ├── DocumentationTest.php
    │   ├── PackageStructureTest.php
    │   ├── AuthenticatorApiTest.php
    │   ├── ModuleApiTest.php
    │   └── NamedArgumentsTest.php
    ├── Unit/
    ├── Integration/
    ├── Interoperability/
    └── Fixtures/
```

Public interfaces live beside their consumers. `Internal` classes are marked `@internal`. Versioned wire encoders and calculators belong here. Keep the public names stable. `AuthenticatorException` is the common SDK exception base. The two specific QR errors extend `QrRenderingException`.

## 6. Implementation notes

### Time, counters and secret sizes

The calculators use whole, non-negative Unix seconds. A time step begins at `intdiv(unixSeconds, periodSeconds) * periodSeconds`. The last valid interval must have a representable exclusive end. Window clipping happens before arithmetic that could overflow. No system clock is sampled by the library.

For event-based codes, `PHP_INT_MAX` is a supported calculation input and the exhaustion marker for verification. The last consumable counter is `PHP_INT_MAX - 1`. A counter of zero is valid. The host advances its own position from `CounterMatch::nextCounter`.

General import accepts 16–1,024 decoded bytes. A new compatible credential uses 20 bytes. The iEX TOTP, Mixed, Letters and Scan profiles require 32 bytes. OCRA requires 20 bytes. The standard parser preserves the declared TOTP settings without inferring a strict policy from the issuer. The strict parser applies the iEX policy before constructing the result. Neither path silently changes a key.

### Wire formats

- The URI reader splits raw delimiters before percent decoding. A literal plus stays a plus. Unknown fields, empty values, duplicate names and inconsistent issuers fail the import. The issuer and account are compared after NFC normalization with a 192-byte limit per component before and after normalization. Scan requires its exact ASCII service ID.
- The two text profiles use different HMAC domains, followed by the width byte, a big-endian 64-bit time step and a big-endian 32-bit attempt index. Up to 64 candidates are allowed. Mixed reads five-bit indices from the most significant end. Letters accepts bytes below 234 before reduction modulo 26.
- OCRA uses the QN08 suite and a 128-byte question field. The decimal question is converted to hexadecimal and padded on the right before byte packing.
- Scan authenticates the original ASCII bytes of `version|service|action|value|unit|target|nonce|expiry`. The request is limited to 384 bytes. A payment uses IEX-SIGN-1. A withdrawal, destination change, feature change or role change uses IEX-SIGN-2. Responses cover the exact supplied value, including any decimal trailing zeros.

### Results and exceptions

| Outcome | Public result |
| --- | --- |
| Timed or counter-based comparison failed | `null` |
| OCRA or Scan response failed, expired or malformed | `false` |
| Incompatible key or profile | `InvalidSecretException` or `InvalidProfileException` |
| Malformed registration or rejected batch | `InvalidEnrollmentException` |
| Unsupported time or counter | `InvalidTimeException`, `TimeOverflowException`, `InvalidCounterException` or `CounterExhaustedException` |
| Invalid operation at issuance | `InvalidChallengeException` |
| Random source failed or text candidates exhausted | `CodeGenerationException` |
| Recovery count out of bounds | `InvalidRecoveryCodeCountException` |
| Local image unavailable, too large or failed | `QrRendererUnavailableException`, `QrCapacityExceededException` or their parent `QrRenderingException` |

Every domain exception extends `AuthenticatorException`. Sensitive results redact ordinary JSON and debug output and reject PHP serialization. Explicitly disclosed text, rendered PNGs and application-owned copies require protection by the caller.

## 7. Compatibility checks

Use [the package checks](README.md#development-checks) and the pinned [fixture IDs](tests/Fixtures/README.md). Interleave independent profiles in one process. Verify the consumer both with and without image dependencies. The contract tests check argument names, method attributes, PSR-4 resolution and PHPDoc coverage.

`composer package` builds a [production archive](README.md#production-archive) with Composer's file filters.
The consumer check compares its file count, paths and contents with the PHP source tree, the manifest
and an explicit list of documentation files. It runs without a Git index.

Use professional English for documentation and comments. Keep public parameter names, order, defaults, return types, exception families and protocol mappings stable. Follow [PSR-1](https://www.php-fig.org/psr/psr-1/), [PSR-4](https://www.php-fig.org/psr/psr-4/) and PSR-12. PHP calls through an interface can depend on the exact [parameter names](https://www.php.net/manual/en/language.oop5.interfaces.php).
