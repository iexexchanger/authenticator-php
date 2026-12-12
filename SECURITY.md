# Security policy for iEX Authenticator for PHP

This policy applies to the PHP library, local QR renderer, examples, tests and release artifacts. See the [release history](https://github.com/iexexchanger/authenticator-php/releases) for published versions. The project has no dedicated reporting address.

## Reporting

Report sensitive issues privately to the project maintainers using an established private channel. Include the package version or revision, PHP version, affected component, observed outcome and a minimal example using synthetic data. Omit secrets, actual codes, QR images, personal details and authorization headers. Confirm the private contact and supported release lines before public distribution.

## Data handling

- Use public RFC vectors and synthetic accounts for development. Never use a real account or payment for testing.
- Generate a separate random seed for each new enrollment. Treat raw seeds, Base32 keys, complete setup URIs, QR images, recovery codes and submitted responses as sensitive.
- Keep sensitive data out of logs, traces, exception messages, metrics, snapshots, queue payloads and test reports. Review middleware and error reporters as well as SDK code.
- Return sensitive values only to the caller. Never write credential data to disk, retain it in shared state or send it to another service. Render QR codes locally in memory.
- Use explicit access to secret-bearing values, redacted debug output and restricted serialization. PHP may retain string copies. Do not promise complete erasure of process memory.

## Trust boundaries

The site owns account authentication, credential protection, session binding, authorization, attempt budgets, trusted time and business operations. The native app owns device keys and local vault access. The PHP library receives the profile, secret and time, counter or challenge directly from the caller.

For a known credential type, import the setup URI through the configured module. It checks the encoded settings against the intended profile. Generic parsing only describes the supplied registration. The application must independently establish the intended issuer, account and Scan service ID. Preserve the exact profile and key policy when restoring an existing credential.

Verification has no side effects. Repeating a valid call with identical inputs can return the same match. The host must enforce one-time use across requests, including simultaneous attempts and the first proof during setup. A caller-supplied previous step can exclude earlier candidates within one calculation. It cannot coordinate separate requests.

For challenges, the host supplies the exact original question or operation and is responsible for its ownership, freshness and single use. The SDK can check the encoded Scan deadline against caller-supplied time. A matching answer neither authenticates the origin of a QR image nor authorizes an operation. OTPs can be relayed.

## Release review

- Exercise malformed inputs, counter bounds, time boundaries, repeated verification and independent calls in one process.
- Test with and without the optional local renderer. Review transitive runtime dependencies and the contents of the distribution. Keep private test configuration and credentials out of archives.
- Record tested PHP and client versions, reference revisions, synthetic fixture IDs and any gaps. Never treat a package structure test as evidence of cryptographic correctness.
- If a real credential might have been disclosed, revoke it through the issuing site, replace it through an authorized enrollment and retire affected pending flows. Preserve only sanitized incident records.
