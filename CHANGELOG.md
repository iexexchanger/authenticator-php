# Release notes

## 1.0.3 · 2026-12-31

This release declares the [MIT license](LICENSE) in the package metadata and includes the full license text with the SDK. The public API and verification behavior are unchanged.

## 1.0.2 · 2026-12-31

- Install the PHP SDK with `composer require iexexchanger/authenticator-php`.
- Follow the revised guide to pair a phone, verify a sign-in and confirm a payment with iEX Scan. Each step explains what the user sees and what the server checks.
- Updated the package description for Composer. The PHP API, device profiles and verification behavior are unchanged from 1.0.1.

If you are upgrading from 1.0.0, review the [application changes](#application-changes) below before deploying.

## 1.0.1 · 2026-12-31

**Breaking API change from 1.0.0.** Update application code before upgrading. Composer constraints that allow patch updates can select this release automatically. Existing device keys and wire formats remain usable with their original settings. Changing the SDK alone does not require users to enroll again.

### Application changes

1. Construct `new Authenticator()` once per issuer configuration. Use `new Configuration(...)` to set issuance defaults or supply a trusted local renderer.
2. Read the six named credential resources directly. For different saved policies in one worker, select a resource with `$auth->forProfile($profile)`. Static selectors and compatibility methods are unavailable.
3. Issue with `enroll`, restore known devices with `import`, and check submissions with `verify`. Use `$auth->enrollment->parse()` and `$auth->enrollment->parseBatch()` only to inspect unclassified links. Both reject extra policy arguments.
4. Retain the current position and challenge state outside the SDK. Keep submitted values as strings. For named calls, use `code` for timed and counter credentials and `response` for OCRA and Scan.

### Implementation and distribution

- Check the complete Sodium delivery path before issuing an encryption key. An incomplete provider raises `CodeGenerationException` and leaves ordinary verification available.
- Write ZIP timestamps in UTC so rebuilding under a different local time zone preserves the archive checksum.
- Separated protocol settings, URI interpretation, bounded candidate searches, matching decisions and optional image rendering.
- Replaced the TOTP factory inheritance chain with a concrete resource and one shared verifier for timed protocols. The counter and timed verifier interfaces now expose only `verify`.
- Added isolated consumer checks for installed release contents, executable README programs and optional provider behavior. Production archives exclude development settings, tooling, source tests, local overrides and dependency locks.

The [quickstart](README.md) and [acceptance rules](SECURITY.md) cover the current caller contract.
