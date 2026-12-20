<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator;

use IEXExchanger\Authenticator\Challenge\Ocra;
use IEXExchanger\Authenticator\Challenge\Scan;
use IEXExchanger\Authenticator\Enrollment\EncryptedEnrollment;
use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUriParser;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Otp\Hotp;
use IEXExchanger\Authenticator\Otp\LetterCodes;
use IEXExchanger\Authenticator\Otp\MixedCodes;
use IEXExchanger\Authenticator\Otp\Totp;
use IEXExchanger\Authenticator\Plugins\Qr\LocalPngRenderer;
use IEXExchanger\Authenticator\Plugins\Qr\QrCodeRenderer;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Recovery\RecoveryCodeGenerator;
use IEXExchanger\Authenticator\Secret\SecretFactory;

/**
 * Select a configured module for enrollment, verification or local rendering.
 *
 * Each static method constructs a stateless service. Applications may reuse that service
 * or inject its verification interface into a handler. No global registry, default key,
 * clock or mutable profile is shared between requests.
 *
 * Existing applications may still construct the entry point and use its instance methods.
 * An injected renderer belongs exclusively to that instance's qrCodes() accessor.
 */
final readonly class Authenticator
{
    /**
     * Select a renderer for this instance without loading the optional image backend.
     *
     * A custom renderer receives the complete enrollment secret or operation payload.
     * Only provide a trusted implementation that processes those values locally.
     *
     * @param QrCodeRenderer|null $qrCodeRenderer A local renderer, or null to use the built-in PNG backend.
     */
    public function __construct(
        private ?QrCodeRenderer $qrCodeRenderer = null,
    ) {
    }

    /**
     * Enroll or verify numeric time-based codes using the issuer's selected profile.
     *
     * Omitting the profile selects SHA-256, eight digits, a 30-second interval and a
     * 32-byte key. For existing registrations, pass the original trusted profile. The
     * module never guesses settings from a submitted code or tries a second profile.
     *
     * @param TotpProfile|null $profile Explicit issuer policy, or null for the iEX default.
     *
     * @return Totp A configured module for issuance, import, generation and verification.
     */
    public static function totp(?TotpProfile $profile = null): Totp
    {
        return new Totp($profile ?? TotpProfile::iex());
    }

    /**
     * Configure an RFC 4226 credential with a fixed decimal width.
     *
     * The caller supplies the expected counter on each check. When a code matches,
     * the result contains both the matching position and the next usable counter.
     *
     * @param int $digits Number of decimal digits, including leading zeros. Defaults to six.
     *
     * @return Hotp A counter-based module with no implicit counter position.
     *
     * @throws InvalidProfileException If the requested width is outside 6–8 digits.
     */
    public static function hotp(int $digits = 6): Hotp
    {
        $profile = new HotpProfile($digits);

        return new Hotp($profile);
    }

    /**
     * Configure the iEX mixed-v1 format for a credential that displays letters and digits.
     *
     * The width participates in the authenticated input. Truncating a longer code
     * would produce a different result from generating the requested width directly.
     *
     * @param int $length Number of symbols provisioned on the device.
     *
     * @return MixedCodes A 30-second verifier using the mixed-v1 alphabet.
     *
     * @throws InvalidProfileException If the length is outside 6–8 symbols.
     */
    public static function mixedCodes(int $length = 8): MixedCodes
    {
        $profile = new MixedCodeProfile($length);

        return new MixedCodes($profile);
    }

    /**
     * Configure the iEX letters-v1 format for codes composed of uppercase ASCII letters.
     *
     * Matching preserves the case of the submitted string. The protocol has its own
     * HMAC domain, so a credential issued for mixed-v1 cannot be substituted here.
     *
     * @param int $length Number of letters selected at enrollment. Defaults to eight.
     *
     * @return LetterCodes A time-based module with a fixed 30-second period.
     *
     * @throws InvalidProfileException If the length is outside 6–8 letters.
     */
    public static function letterCodes(int $length = 8): LetterCodes
    {
        $profile = new LetterCodeProfile($length);

        return new LetterCodes($profile);
    }

    /**
     * Open the OCRA suite for a service that issues eight-digit decimal questions.
     *
     * Keep the original question as a string. The service binds that question to its
     * intended operation and determines when it expires or has already been used.
     *
     * @return Ocra An enrollment and response verifier for OCRA-1:HOTP-SHA1-6:QN08.
     */
    public static function ocra(): Ocra
    {
        return new Ocra();
    }

    /**
     * Create operation challenges and compare responses from an enrolled iEX Scan device.
     *
     * Retain the exact issued payload for verification. Reconstructing it later could
     * change a decimal amount, a target or the nonce that the device authenticated.
     *
     * @return Scan A local implementation of the IEX-SIGN-1 and IEX-SIGN-2 formats.
     */
    public static function scan(): Scan
    {
        return new Scan();
    }

    /**
     * Import a credential that the application already holds.
     *
     * Select fromBase32() for a manual setup key or fromBytes() for decoded key material.
     * To issue a new key, use the selected credential module so its length follows the profile.
     *
     * @return SecretFactory Explicit import paths for the two supported representations.
     */
    public static function secrets(): SecretFactory
    {
        return new SecretFactory();
    }

    /**
     * Protect a pending registration for a mobile client supporting encrypted enrollment.
     *
     * @param Enrollment $enrollment Original pending credential, retained by the issuing service.
     * @param int $unixSeconds Trusted server issue time. The host enforces expiry and one-time confirmation.
     *
     * @return EncryptedEnrollment A QR payload and an independent key to deliver through separate channels.
     *
     * @throws InvalidEnrollmentException If the timestamp or encoded payload exceeds the format limits.
     * @throws CodeGenerationException If secure issuance is unavailable.
     */
    public static function encryptedEnrollment(
        #[\SensitiveParameter] Enrollment $enrollment,
        int $unixSeconds,
    ): EncryptedEnrollment {
        return new EncryptedEnrollment($enrollment, $unixSeconds);
    }

    /**
     * Read enrollment links while preserving the issuer's algorithm, width and moving factor.
     *
     * Use this parser to inspect an unknown format or process a batch. If the application
     * already knows the expected profile, import the link through that credential module.
     *
     * @return EnrollmentUriParser A parser for individual links and bounded batches.
     */
    public static function enrollmentUris(): EnrollmentUriParser
    {
        return new EnrollmentUriParser();
    }

    /**
     * Prepare a fresh set of backup credentials for a user who may lose access to a device.
     *
     * Each issuance is independent. The application controls disclosure, replacement
     * and redemption of the codes returned by the generator.
     *
     * @return RecoveryCodeGenerator A generator that retains no previously issued values.
     */
    public static function recoveryCodes(): RecoveryCodeGenerator
    {
        return new RecoveryCodeGenerator();
    }

    /**
     * Select a local QR renderer without loading an image encoder during OTP calculations.
     *
     * A supplied renderer sees the original credential or operation. Its scope is limited
     * to this call, so a long-lived worker cannot reuse it for an unrelated customer.
     *
     * @param QrCodeRenderer|null $renderer Trusted implementation or null for the built-in PNG renderer.
     *
     * @return QrCodeRenderer A renderer accepting both enrollment URIs and Scan challenges.
     */
    public static function qr(?QrCodeRenderer $renderer = null): QrCodeRenderer
    {
        return $renderer ?? new LocalPngRenderer();
    }

    /**
     * Obtain the renderer used for enrollment links and operation challenges.
     *
     * The built-in renderer checks image dependencies when renderPng() runs.
     * Applications that only need a setup URI can use every other module without GD.
     *
     * @return QrCodeRenderer The injected renderer or the local PNG implementation.
     */
    public function qrCodes(): QrCodeRenderer
    {
        return self::qr($this->qrCodeRenderer);
    }
}
