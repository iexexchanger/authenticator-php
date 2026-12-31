# How the PHP SDK works

One client represents an issuer configuration. A credential resource represents one verification policy. The application owns the short-lived inputs and the durable state. This division lets a worker serve many devices without retaining their secrets or looking up a user's identity.

## Follow one sign-in

1. The application loads a credential after authenticating the request context. It reads the original profile, protected key, credential revision and most recently accepted position.
2. `$auth->forProfile($profile)` selects the resource for that exact policy. A handler that already received the appropriate `TimeBasedCodeVerifier` or `CounterBasedCodeVerifier` can skip selection.
3. Import the key through `secrets`. Supply the submitted string and trusted time or counter to `verify`. The resource validates the key policy, bounds the search and compares every eligible candidate of the required width.
4. The caller receives a match, an ordinary refusal or a typed error. Only the caller can [commit acceptance](SECURITY.md#consume-a-match-once). The resource remains ready for another device.

For new devices, `Configuration` supplies defaults for `totp`, `hotpDigits`, `mixedLength`, `letterLength` and the optional `qrRenderer`. Fixed challenge suites need no parameters. Each resource exposes its selected `profile()` method. Changing defaults for future enrollments does not migrate any stored policy.

## Source map

| Responsibility | Source |
| --- | --- |
| Client construction and selection | `src/Authenticator.php`, `src/Configuration.php` |
| Public operations | `src/Resources/` holds the six credential resources, Secrets, RecoveryCodes and EnrollmentLinks |
| Issuer settings | `src/Profile/` defines immutable device policies, digest selection and issuance sizes |
| Verification | `src/Verification/` contains the two narrow interfaces, the window and both match types |
| Return values | `src/Enrollment/`, `src/Otp/`, `src/Secret/`, `src/Recovery/` and `src/Challenge/` |
| URI and setup rules | `src/Internal/Enrollment/` contains the shared reader, writer, field grammar and optional Sodium envelope |
| Calculations and search | `src/Internal/Otp/`, `src/Internal/Verification/` and `src/Internal/Challenge/` |
| Optional PNG rendering | `src/Plugins/Qr/` contains the local renderer and its injection contract |
| Failure types | `src/Exception/` derives operational failures from `AuthenticatorException` |

Composer maps `IEXExchanger\Authenticator\` to `src/`. Treat `Internal` and members marked `@internal` as implementation details. Credential classes are final. The shared timed resource implements the verification interface, and the provisioning trait connects each family to one import and key issuance path.

## Operations by resource

The six credential resources expose their selected profile alongside the operations below. Selecting a device with `forProfile` requires a trusted policy and does not generate a new key.

| Resource | Operations |
| --- | --- |
| `totp`, `hotp`, `mixed`, `letters` | `enroll`, `generateSecret`, `import`, `generate`, `verify` |
| `ocra` | `enroll`, `generateSecret`, `import`, `verify` |
| `scan` | `enroll`, `generateSecret`, `import`, `verify` and the five [challenge builders](#challenges) |
| `secrets` | `fromBytes`, `fromBase32` |
| `enrollment` | `parse`, `parseBatch`, `encrypt` |
| `recovery` | `generate` |
| `qr` | `renderPng` |

## Select a protocol

| Enrollment authority | Output | New key | Device input |
| --- | --- | --- | --- |
| `otpauth://totp` | 6–8 digits | 20, 32 or 64 bytes for SHA-1, SHA-256 or SHA-512 | Unix seconds, period 1–4,294,967,295 |
| `otpauth://hotp` | 6–8 digits | 20 bytes | Explicit event counter |
| `iexauth://mixed-v1` | 6–8 mixed symbols | 32 bytes | Unix seconds, 30-second step |
| `iexauth://letters-v1` | 6–8 uppercase letters | 32 bytes | Unix seconds, 30-second step |
| `iexauth://ocra-qn08` | 6 digits | 20 bytes | Original 8-digit decimal question |
| `iexauth://scan-v1` | 8 digits | 32 bytes | Exact operation, service ID and trusted Unix second |

The iEX TOTP preset uses SHA-256, eight digits, 30 seconds and exactly 32 key bytes. Standard numeric imports accept 16 through 1,024 decoded bytes. A profile-specific import checks the encoded options and retains the selected local key rule. A generic reader cannot infer that rule from a TOTP URI. Test third-party clients with the exact algorithm, width and period being issued.

### Time and event positions

All calculations use non-negative 64-bit PHP integers. Bind the upper endpoint before multiplication or addition so PHP cannot promote an overflowing integer to a float.

An interval covers `[validFrom, expiresAt)`. Its exclusive end must be representable. The caller independently selects zero through two neighboring steps in each direction. HOTP allows zero through ten extra forward positions. Generation can use the final integer. HOTP acceptance and enrollment must leave room for a successor.

`MatchingPositions::search` keeps the first and last match. Timed verification rejects the whole submission if the first match belongs to consumed history. Otherwise it returns the latest match. HOTP accepts only when the two positions agree. This handles adjacent equal codes without keeping a cache or stopping the search at the first match.

### Setup and transfer

Each `enroll` obtains a fresh random credential. `generateSecret` is available for a host with its own provisioning format. Import retains the existing key. The Base32 path accepts canonical padded or unpadded text in either ASCII case. Recovery generation issues one through 100 independent 16-byte values.

`LinkFormat` defines authorities, allowed fields and protocol parameters. `LinkCodec` reads each component once and writes the canonical URI. A single link is at most 8,192 UTF-8 bytes. A batch has 1–64 entries and a 256 KiB budget. A malformed item or repeated normalized identity rejects the batch. Account labels are NFC-normalized and limited to 192 bytes per component. `iex_domain` is an optional lowercase IDNA search hint.

`$auth->enrollment->encrypt($pending, $unixSeconds)` uses PHP Sodium to seal the canonical URI with XChaCha20-Poly1305. The authenticated header is `IEXSETUP1:<issued-at>:`. The body is unpadded Base64url encoding of the nonce and authenticated ciphertext. Give the recipient the independent key through a separate channel. The issuer enforces a 300-second exclusive deadline. The built-in QR renderer admits at most 2,331 bytes and renders one level-M PNG in memory.

### Challenges

OCRA verifies the exact QN08 suite from [RFC 6287](https://www.rfc-editor.org/rfc/rfc6287). The caller supplies and consumes the original question. Scan accepts a maximum of 384 ASCII bytes and a remaining lifetime of 1–120 seconds. Store `revealPayload()` for the intended owner and operation. Never reconstruct the payload from a formatted display.

| Scan method | Wire action | Required fields beyond context |
| --- | --- | --- |
| `forPayment` | IEX-SIGN-1 PAY | Amount string, asset, recipient |
| `forWithdrawal` | IEX-SIGN-2 WITHDRAW | Amount string, asset, destination |
| `forPayoutDestinationChange` | IEX-SIGN-2 PAYOUT | IBAN or wallet type and destination |
| `forSecurityChange` | IEX-SIGN-2 SECURITY | Enable or disable MFA or a passkey |
| `forRoleChange` | IEX-SIGN-2 ADMIN | Grant or revoke the auditor or editor role for one user |

Pass a `ScanContext` with `serviceId`, `unixSeconds` and `expiresAt`. Use the enums in `Challenge` for actions and categories. Each operation receives a fresh nonce. `verify` compares the exact original bytes and checks the enrolled service and deadline. It never executes the operation.

## Add a protocol or operation

1. Obtain independent device fixtures for issuance, verification, rejection and the exact time or counter boundaries. Start with a failing test through `Authenticator`.
2. Give a new protocol an explicit version, profile, key policy and enrollment field set. Update both directions of URI handling and the profile selector. Add a new Scan action to the existing action grammar when its envelope is unchanged.
3. Keep candidate calculation deterministic. Reuse timed or counter matching only if the new protocol has the same collision and consumption rules. Keep entropy in issuance and external effects in the host.
4. Add a runnable caller example, an import round trip, named or typed input checks and a consumer test for the packaged API. Update release notes for any public signature or default change.
5. Run `composer check` and `composer audit` in a source checkout. Verify the ZIP checksum, extract it into a fresh directory, install runtime dependencies only and run `php tests/Consumer/without-qr.php /path/to/extracted` and `php tests/Consumer/verify-readme.php /path/to/extracted` from the checkout.

Review the [integration responsibilities](SECURITY.md) before enabling a new protocol. A passing SDK suite cannot establish the application's replay protection or device storage policy.
