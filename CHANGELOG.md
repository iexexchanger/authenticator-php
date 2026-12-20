# Changelog

## v1.0.0 — 2026-12-20

- Added optional encrypted enrollment with PHP Sodium, a separate random unlock key and a five-minute issuance window. The server still owns one-time activation.
- Accept Unicode search domains and emit their lowercase IDNA form.

- Added an optional trailing `searchDomain` argument to all six enrollment modules and their compatibility methods. Registration links and locally rendered QR images carry the `iex_domain` extension only when supplied. Import exposes the normalized hostname through `Enrollment::$searchDomain`. Existing calls retain their original wire format.

## v0.2.0 — 2026-12-12

### Public API

- Select a configured module through `Authenticator::totp()`, `hotp()`, `mixedCodes()`, `letterCodes()`, `ocra()` or `scan()`. TOTP defaults to the iEX profile. Pass the original settings for existing credentials.
- Inspect the active settings with `profile()`. Call `enroll()` to issue a key, or `import()` to check an existing registration against the selected module. The initial HOTP counter defaults to zero.
- Use `generate()` and `verify()` for timed and counter-based codes. Both challenge modules expose `verify()`. The application still owns one-time acceptance.
- Select a local QR renderer with `Authenticator::qr()`. Existing calls and named arguments remain available. See the [migration guide](docs/migration.md) for changes visible through reflection.

### Validation and performance

- Apply the same key length and code width rules to issuance, import and calculation.
- Check individual URI and batch limits before processing a list. Avoid redundant Unicode normalization for identical issuer labels.
- Skip creating a time window object for current-step verification and mark the timed code constructor argument as sensitive in PHP traces.

### Distribution

- Build and verify the [production ZIP](README.md#production-archive) as part of `composer check`.
- Include ten [executable examples](examples/README.md), a [Russian quickstart](docs/quickstart.ru.md) and the test suite in the repository.

## v0.1.0 — 2026-12-12

- Added the PHP 8.5 SDK with one `Authenticator` entry point and no framework or persistence dependency.
- Added [device enrollment](README.md#enroll-a-device) with a setup URI, a manual Base32 key and optional local PNG rendering.
- Added [time-based verification](README.md#verify-a-time-based-code) for iEX, compatible and custom TOTP profiles, mixed codes and letter codes. Each match reports the time step and its signed offset from the current step.
- Added [HOTP verification](README.md#verify-a-counter-based-code) with bounded forward search and separate matched and next counters.
- Added [OCRA and iEX Scan](README.md#ocra-and-iex-scan) for question responses and five types of operation confirmation.
- Added [key import, setup link parsing and recovery codes](README.md#operations-by-public-method), including strict iEX TOTP import and all-or-nothing batch parsing.
