<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator;

use IEXExchanger\Authenticator\Plugins\Qr\LocalPngRenderer;
use IEXExchanger\Authenticator\Plugins\Qr\QrCodeRenderer;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Resources\EnrollmentLinks;
use IEXExchanger\Authenticator\Resources\Hotp;
use IEXExchanger\Authenticator\Resources\LetterCodes;
use IEXExchanger\Authenticator\Resources\MixedCodes;
use IEXExchanger\Authenticator\Resources\Ocra;
use IEXExchanger\Authenticator\Resources\RecoveryCodes;
use IEXExchanger\Authenticator\Resources\Scan;
use IEXExchanger\Authenticator\Resources\Secrets;
use IEXExchanger\Authenticator\Resources\Totp;

/**
 * Start an offline enrollment, verification or approval from one immutable client.
 *
 * Use the named resources for the application's issuance policies. For an existing
 * device select its trusted profile explicitly. Both paths return the same resource
 * types, so a sign-in handler can depend on a verification interface alone.
 *
 * The caller supplies every credential and moving factor. A successful comparison
 * becomes an acceptance only after the application consumes the returned position
 * or challenge in its own durable state.
 */
final readonly class Authenticator
{
    public Totp $totp;
    public Hotp $hotp;
    public MixedCodes $mixed;
    public LetterCodes $letters;
    public Ocra $ocra;
    public Scan $scan;
    public Secrets $secrets;
    public EnrollmentLinks $enrollment;
    public RecoveryCodes $recovery;
    public QrCodeRenderer $qr;

    /**
     * Assemble reusable resources without acquiring keys, reading a clock or opening a session.
     *
     * Image encoding and encrypted setup are optional. A verifier-only installation can
     * construct the full client even when those providers are absent.
     *
     * @param Configuration $configuration Validated defaults and an optional trusted local renderer.
     */
    public function __construct(Configuration $configuration = new Configuration())
    {
        $this->ocra = new Ocra();
        $this->scan = new Scan();
        $this->totp = $this->forProfile($configuration->totp);
        $this->hotp = $this->forProfile($configuration->hotp);
        $this->mixed = $this->forProfile($configuration->mixed);
        $this->letters = $this->forProfile($configuration->letters);

        $this->secrets = new Secrets();
        $this->enrollment = new EnrollmentLinks();
        $this->recovery = new RecoveryCodes();
        $this->qr = $configuration->qrRenderer ?? new LocalPngRenderer();
    }

    /**
     * Resolve a stored issuer policy for a single device, independently of client defaults.
     *
     * Supply an authenticated record. An arbitrary setup link cannot establish an issuer
     * or prove which key policy applies. Fixed challenge suites need no extra settings.
     * Variable profiles are bound to a fresh resource that retains the supplied policy
     * without changing this client or keeping a per-device cache.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Trusted settings.
     *
     * @return Totp|Hotp|MixedCodes|LetterCodes|Ocra|Scan A resource for precisely one credential family.
     *
     * @phpstan-return ($profile is TotpProfile ? Totp :
     *     ($profile is HotpProfile ? Hotp :
     *     ($profile is MixedCodeProfile ? MixedCodes :
     *     ($profile is LetterCodeProfile ? LetterCodes :
     *     ($profile is ChallengeProfile::OcraQn08 ? Ocra : Scan)))))
     */
    public function forProfile(
        TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
    ): Totp|Hotp|MixedCodes|LetterCodes|Ocra|Scan {
        return match (true) {
            $profile instanceof TotpProfile => new Totp($profile),
            $profile instanceof HotpProfile => new Hotp($profile),
            $profile instanceof MixedCodeProfile => new MixedCodes($profile),
            $profile instanceof LetterCodeProfile => new LetterCodes($profile),
            $profile === ChallengeProfile::OcraQn08 => $this->ocra,
            $profile === ChallengeProfile::ScanV1 => $this->scan,
        };
    }
}
