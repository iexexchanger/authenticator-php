<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Enrollment\EncryptedEnrollment;
use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Internal\Qr\QrCapacity;
use IEXExchanger\Authenticator\Internal\RandomBytes;
use SodiumException;

/**
 * Produce the versioned setup format understood by the native client.
 *
 * Sodium is resolved only when sealing a registration. A deployment that
 * issues plain setup links can import and verify credentials without loading
 * an encryption or image provider.
 *
 * @internal
 */
final class SetupEnvelope
{
    private const int LIFETIME_SECONDS = 300;

    /**
     * Authenticate the literal issue-time header alongside the canonical registration.
     *
     * The mobile decoder expects an unpadded Base64url sequence containing the
     * nonce followed by ciphertext and tag. Wipe the local binary key on every
     * exit after generation. The separately encoded unlock key remains available
     * for delivery through the result.
     *
     * @param Enrollment $enrollment Pending credential whose complete setup link becomes the plaintext.
     * @param int $unixSeconds Trusted whole-second issue time, with room for a five-minute lifetime.
     *
     * @return EncryptedEnrollment A bounded image payload and independent unlock value.
     *
     * @throws InvalidEnrollmentException If the lifetime or encoded payload exceeds the protocol limits.
     * @throws CodeGenerationException If secure randomness or the Sodium operation is unavailable.
     */
    public static function seal(#[\SensitiveParameter] Enrollment $enrollment, int $unixSeconds): EncryptedEnrollment
    {
        if ($unixSeconds <= 0 || $unixSeconds > PHP_INT_MAX - self::LIFETIME_SECONDS) {
            throw new InvalidEnrollmentException('Invalid enrollment time.');
        }

        // The runtime may disable individual extension functions. Check the complete
        // delivery path before creating a key that the finalizer must be able to wipe.
        if (
            !function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')
            || !function_exists('sodium_bin2base64')
            || !function_exists('sodium_memzero')
        ) {
            throw new CodeGenerationException('Encrypted setup requires PHP Sodium.');
        }

        $header = 'IEXSETUP1:' . $unixSeconds . ':';
        $nonce = RandomBytes::generate(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $key = RandomBytes::generate(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);

        try {
            $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $enrollment->uri->reveal(),
                $header,
                $nonce,
                $key,
            );

            $encoding = SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING;
            $payload = $header . sodium_bin2base64($nonce . $ciphertext, $encoding);

            if (strlen($payload) > QrCapacity::MAX_BYTES) {
                throw new InvalidEnrollmentException('Encrypted setup exceeds QR capacity.');
            }

            return new EncryptedEnrollment(
                qr: new EnrollmentUri($payload),
                expiresAt: $unixSeconds + self::LIFETIME_SECONDS,
                unlockKey: sodium_bin2base64($key, $encoding),
            );
        } catch (SodiumException) {
            throw new CodeGenerationException('Cannot create encrypted enrollment.');
        } finally {
            sodium_memzero($key);
        }
    }
}
