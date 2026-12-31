<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Enrollment\EncryptedEnrollment;
use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Internal\Enrollment\LinkCodec;
use IEXExchanger\Authenticator\Internal\Enrollment\SetupEnvelope;

/**
 * Inspect unclassified setup links or protect a pending registration for delivery.
 *
 * A successful parse describes what an input claims. When the application already
 * knows the profile, import through the configured credential resource instead.
 * The host authenticates the issuer and confirms possession before activation.
 */
final readonly class EnrollmentLinks
{
    private const int MAX_LINKS = 64;
    private const int MAX_BATCH_BYTES = 256 * 1024;

    /**
     * Restore a single credential with the settings encoded by its issuer.
     *
     * The URI cannot express a stricter local TOTP key policy. Generic inspection
     * therefore preserves the declared parameters without inferring trust from
     * the account label, service name or optional search domain.
     *
     * @param string $uri Unmodified otpauth or iexauth link, at most 8,192 bytes.
     *
     * @return Enrollment Canonical registration retaining the exact original credential.
     *
     * @throws InvalidEnrollmentException If the URI is invalid or a second policy argument is supplied.
     */
    public function parse(#[\SensitiveParameter] string $uri): Enrollment
    {
        self::requireUnboundRead(func_num_args());

        return LinkCodec::read($uri);
    }

    /**
     * Validate an entire import before exposing credentials to the application.
     *
     * Normalized issuer and account pairs must be unique across all profiles.
     * Changing a key, counter or search hint cannot distinguish two records with
     * the same identity. A Scan service occupies the issuerless account space.
     *
     * @param list<string> $uris Between 1 and 64 setup links with a combined size of at most 256 KiB.
     *
     * @return list<Enrollment> Complete batch in the supplied order, with no state retained.
     *
     * @throws InvalidEnrollmentException If the list, arguments, byte budget or a registration is invalid.
     */
    public function parseBatch(#[\SensitiveParameter] array $uris): array
    {
        self::requireUnboundRead(func_num_args());
        self::checkBudget($uris);

        $identities = [];
        $registrations = [];

        foreach ($uris as $uri) {
            $registration = $this->parse($uri);

            // Neither validated component can contain NUL. The separator therefore
            // distinguishes every pair without changing the case of either label.
            $name = $registration->accountName ?? $registration->serviceId;
            $identity = $registration->issuer . "\0" . $name;

            if (isset($identities[$identity])) {
                throw new InvalidEnrollmentException('Duplicate enrollment in batch.');
            }

            $identities[$identity] = true;
            $registrations[] = $registration;
        }

        return $registrations;
    }

    /**
     * Seal the same pending registration for a client that supports IEXSETUP1.
     *
     * Every call uses an independent unlock key and nonce. Deliver the key on a
     * separate trusted channel and invalidate pending registrations on the host
     * after expiry or successful confirmation.
     *
     * @param Enrollment $enrollment The exact pending registration retained by the issuer.
     * @param int $unixSeconds Trusted positive issue time in whole Unix seconds.
     *
     * @return EncryptedEnrollment A QR payload, separate unlock key and exclusive expiry.
     *
     * @throws InvalidEnrollmentException If the timestamp or final QR payload is outside protocol limits.
     * @throws CodeGenerationException If Sodium or the secure random source is unavailable.
     */
    public function encrypt(#[\SensitiveParameter] Enrollment $enrollment, int $unixSeconds): EncryptedEnrollment
    {
        return SetupEnvelope::seal($enrollment, $unixSeconds);
    }

    /**
     * Prevent a generic read from being mistaken for a profile check.
     *
     * PHP accepts extra positional arguments on user-defined methods. Reject
     * them before reading the input so a dynamic call with an expected policy
     * never receives a successful registration without that check.
     *
     * @param int $argumentCount Number of arguments at the public method boundary.
     *
     * @return void A successful check permits inspection without a supplied policy.
     *
     * @throws InvalidEnrollmentException If the caller supplied extra arguments.
     */
    private static function requireUnboundRead(int $argumentCount): void
    {
        if ($argumentCount !== 1) {
            throw new InvalidEnrollmentException('Use a configured credential resource to check a profile.');
        }
    }

    /**
     * Bound work and memory before splitting or decoding the first link.
     *
     * PHP validates the outer array only. Check runtime element types and
     * list keys here so dynamic callers get the same domain error as typed ones.
     *
     * @param array<array-key, mixed> $uris Untrusted registrations at the public array boundary.
     *
     * @return void Successful completion permits decoding the individual links.
     *
     * @throws InvalidEnrollmentException If the array shape or a byte budget is invalid.
     */
    private static function checkBudget(#[\SensitiveParameter] array $uris): void
    {
        if ($uris === [] || count($uris) > self::MAX_LINKS || !array_is_list($uris)) {
            throw new InvalidEnrollmentException('Expected a list of 1 to 64 enrollment URIs.');
        }

        $remainingBytes = self::MAX_BATCH_BYTES;

        foreach ($uris as $uri) {
            if (!is_string($uri)) {
                throw new InvalidEnrollmentException('Each registration must be a URI string.');
            }

            $size = strlen($uri);

            if ($size > LinkCodec::MAX_BYTES || $size > $remainingBytes) {
                throw new InvalidEnrollmentException('Enrollment URI or batch exceeds the size limit.');
            }

            $remainingBytes -= $size;
        }
    }
}
