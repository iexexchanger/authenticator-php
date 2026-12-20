<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Internal\RedactsSensitiveData;
use JsonSerializable;
use Random\RandomException;
use SensitiveParameterValue;
use SodiumException;

/**
 * A short-lived authenticated envelope for a single registration.
 *
 * The sender must deliver the unlock key independently of the image.
 * Possession of both values permits offline recovery of the original registration.
 */
final readonly class EncryptedEnrollment implements JsonSerializable
{
    use RedactsSensitiveData;

    public EnrollmentUri $qr;
    public int $expiresAt;
    private SensitiveParameterValue $key;

    /**
     * Issue a new key and nonce for every image. The timestamp is authenticated as written.
     *
     * @internal Use Authenticator::encryptedEnrollment().
     *
     * @param Enrollment $enrollment Validated pending registration.
     * @param int $unixSeconds Trusted positive Unix time at issuance.
     *
     * @throws InvalidEnrollmentException If the timestamp or QR capacity is exceeded.
     * @throws CodeGenerationException If Sodium or a secure random source is unavailable.
     */
    public function __construct(#[\SensitiveParameter] Enrollment $enrollment, int $unixSeconds)
    {
        if ($unixSeconds <= 0 || $unixSeconds > PHP_INT_MAX - 300) {
            throw new InvalidEnrollmentException('Invalid enrollment time.');
        }

        if (!function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
            throw new CodeGenerationException('Encrypted setup requires PHP Sodium.');
        }

        $header = 'IEXSETUP1:' . $unixSeconds . ':';

        try {
            $key = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
            $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $enrollment->uri->reveal(),
                $header,
                $nonce,
                $key,
            );
            $variant = SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING;
            $payload = $header . sodium_bin2base64($nonce . $ciphertext, $variant);
            $this->key = new SensitiveParameterValue(sodium_bin2base64($key, $variant));
        } catch (RandomException|SodiumException) {
            throw new CodeGenerationException('Cannot create encrypted enrollment.');
        } finally {
            if (isset($key)) {
                sodium_memzero($key);
            }
        }

        if (strlen($payload) > 2331) {
            throw new InvalidEnrollmentException('Encrypted setup exceeds QR capacity.');
        }

        $this->qr = new EnrollmentUri($payload);
        $this->expiresAt = $unixSeconds + 300;
    }

    /**
     * Retrieve the separate high-entropy key for delivery to the intended device.
     *
     * @return string Exactly 43 case-sensitive base64url characters. Keep them out of the QR and logs.
     */
    public function unlockKey(): string
    {
        /** @var string $key */
        $key = $this->key->getValue();

        return $key;
    }
}
