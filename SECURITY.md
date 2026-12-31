# Integrating iEX Authenticator safely

A successful comparison proves that the supplied response agrees with the selected key and inputs. The application controls the account, session, attempt budget, replay history and business action. Keep those checks together in the service that can commit the result.

## Enroll and rotate

- Authenticate the account owner before adding or replacing a device. Keep the pending registration separate from active credentials and give it a short lifetime.
- Issue a fresh key per device. Protect it in application storage and restrict access to the verifier. Record the original profile, including the strict iEX key policy, and any initial counter.
- Use the configured resource's `import()` when restoring a known profile. Generic parsing describes data supplied by the caller. Check the intended issuer, user and service independently. A search domain is only a display hint.
- A setup URI or manual Base32 value is a copy of the key. Render images locally and exclude them from logs, telemetry, browser history, caches and external QR services.
- For encrypted setup, deliver the QR and the unlock key on independent trusted channels. Reject confirmation at or after `expiresAt`. A party with both pieces can recover the URI offline even after the confirmation window closes.
- Activate only after verifying possession and consuming the initial proof. Retire the replaced credential and invalidate any pending copies as part of the same account change.

## Consume a match once

A second worker can verify the same submission before the first one commits. Use a conditional update for the specific owner, device and credential version. For example, a PostgreSQL host can consume a TOTP or text-code match with this statement.

```sql
UPDATE authenticators
SET last_step = $1
WHERE id = $2
  AND account_id = $3
  AND credential_version = $4
  AND enabled
  AND last_step IS NOT DISTINCT FROM $5
  AND (last_step IS NULL OR last_step < $1)
RETURNING id
```

Bind `$1` to the returned `matchedStep`. Take the credential ID, account ID and credential version for `$2` through `$4` from the authenticated record. Bind `$5` to the exact `lastAcceptedStep` supplied to `verify()`. Pass SQL `NULL` for a device with no accepted step. Zero is a real step.

Two adjacent intervals can display the same code. A worker that verified both intervals against old history may propose a later step even though another worker has since consumed the earlier match. The null-safe comparison rejects a result based on stale history.

Require exactly one returned row. Commit acceptance and any durable authorization effect together. Release the session only after a successful commit. Treat a stale version, lost race or failed write as a refusal.

| Proof | State to check and consume |
| --- | --- |
| TOTP, Mixed, Letters | Supply the highest accepted step on each attempt. Advance only to a strictly newer match. A future step may skip an otherwise valid interval. |
| HOTP | Require the stored counter to equal the value used for verification. Replace it with `nextCounter`, including after resynchronization. Never reset it from a restored URI. |
| OCRA | Load the original eight-digit question from a pending record. Check its owner, intended action, deadline and unused status. Consume it once. |
| Scan | Retain the exact payload, service ID and intended operation. Check the deadline again when committing. Consume that single pending operation before allowing execution. |
| Recovery | Store protected verification material, disclose each batch once, mark each value used atomically and revoke superseded batches. |

For external side effects, record a unique operation in the same transaction and use an idempotent delivery mechanism. Rechecking a response cannot resolve an uncertain external outcome.

Use an authenticated protected channel. Apply server-side attempt limits before expensive work, including invalid and expired submissions. Keep clock allowances and counter look-ahead small. OTPs can be relayed. See [RFC 6238 §5.2](https://www.rfc-editor.org/rfc/rfc6238#section-5.2), [RFC 4226 §7](https://www.rfc-editor.org/rfc/rfc4226#section-7) and [NIST SP 800-63B §3.1.4](https://pages.nist.gov/800-63-4/sp800-63b.html#singlefactorotp).

## Diagnostics and failure handling

The PHP implementation marks credential-bearing parameters with `SensitiveParameter` and verification methods with `NoDiscard`. Protected results redact ordinary JSON and debug output and reject native serialization. Keep `zend.exception_ignore_args` enabled in production and check the behavior of your framework’s exception reporter.

PHP cannot guarantee complete erasure of process memory. Explicitly disclosed strings, buffers, custom renderer inputs and caller-owned copies remain sensitive. A provider failure or a validation error must stop the current attempt. Avoid automatic fallback to another issuer profile or an unencrypted setup channel.

Record aggregate outcomes, duration and a non-sensitive correlation ID. Separate denied comparisons, stale writes and operational failures without logging account labels, tokens, keys, original actions or image data.

## Report an issue

Use a private channel with the project maintainers. Include the exact package revision, PHP and extension versions, affected operation and a minimal example with synthetic data. Remove real keys, codes, URLs, images and customer data. If credential material was exposed, disable the affected enrollment and issue a replacement through an authenticated flow.
