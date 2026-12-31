<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator;

use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Plugins\Qr\QrCodeRenderer;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Select the issuance defaults for one application or tenant.
 *
 * Each width becomes a validated profile at construction. The configuration has no place
 * for a key, an account identifier, a moving counter or a clock. This makes it possible
 * to reuse a client in a long-lived worker across independent verification requests.
 */
final readonly class Configuration
{
    public TotpProfile $totp;
    public HotpProfile $hotp;
    public MixedCodeProfile $mixed;
    public LetterCodeProfile $letters;

    /**
     * Bind settings before an application accepts any new registrations.
     *
     * Pass the original profile to Authenticator::forProfile() when a device differs
     * from these defaults. A renderer sees the complete credential or action and must
     * process it locally. Supplying no renderer defers loading image dependencies.
     *
     * @param TotpProfile|null $totp Issuer policy, defaulting to the strict iEX SHA-256 preset.
     * @param int $hotpDigits Number of decimal digits for RFC 4226, including leading zeros.
     * @param int $mixedLength Number of authenticated symbols for mixed-v1.
     * @param int $letterLength Number of uppercase ASCII letters for letters-v1.
     * @param QrCodeRenderer|null $qrRenderer Trusted renderer scoped to clients built with these settings.
     *
     * @throws InvalidProfileException If a requested width falls outside six through eight.
     */
    public function __construct(
        ?TotpProfile $totp = null,
        int $hotpDigits = 6,
        int $mixedLength = 8,
        int $letterLength = 8,
        public ?QrCodeRenderer $qrRenderer = null,
    ) {
        $this->totp = $totp ?? TotpProfile::iex();
        $this->hotp = new HotpProfile($hotpDigits);
        $this->mixed = new MixedCodeProfile($mixedLength);
        $this->letters = new LetterCodeProfile($letterLength);
    }
}
