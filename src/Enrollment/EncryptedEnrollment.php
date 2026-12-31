<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Keep the sealed QR payload and its independent unlock value in one result.
 *
 * Display only the payload on the QR channel. Anyone who obtains both parts
 * can recover the setup URI offline, even if the issuing application has
 * already closed its confirmation window.
 */
final readonly class EncryptedEnrollment extends SensitiveString
{
    /**
     * Carry an already sealed registration without retaining the original credential.
     *
     * The issuing resource calculates the exclusive expiration and produces a
     * new unlock value for every envelope. A caller must enforce that deadline
     * when confirming possession and accepting the registration.
     *
     * @internal Obtain an envelope through the enrollment resource's encrypt operation.
     *
     * @param EnrollmentUri $qr IEXSETUP1 payload containing the nonce and authenticated ciphertext.
     * @param int $expiresAt Exclusive registration deadline in Unix seconds.
     * @param string $unlockKey Independent Base64url key for the intended device.
     */
    public function __construct(
        #[\SensitiveParameter] public EnrollmentUri $qr,
        public int $expiresAt,
        #[\SensitiveParameter] string $unlockKey,
    ) {
        parent::__construct($unlockKey);
    }

    /**
     * Disclose the unlock value for delivery through a separate trusted channel.
     *
     * The returned string no longer has the diagnostic protections of the
     * wrapper. Keep it out of the QR image, logs and notification previews.
     *
     * @return string Exactly 43 case-sensitive Base64url characters without padding.
     */
    public function unlockKey(): string
    {
        return $this->contents();
    }
}
