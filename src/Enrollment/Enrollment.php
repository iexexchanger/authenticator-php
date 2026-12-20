<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Challenge\ScanPayloadCodec;
use IEXExchanger\Authenticator\Internal\Enrollment\EnrollmentUriEncoder;
use IEXExchanger\Authenticator\Internal\Enrollment\LabelNormalizer;
use IEXExchanger\Authenticator\Internal\RedactsSensitiveData;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Internal\Verification\CounterMatcher;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use JsonSerializable;

/**
 * Represent a complete enrollment after profile, label and key validation.
 *
 * A standard account has a display name and an optional issuer. Scan registrations use a service ID
 * instead. The canonical URI and the manual key refer to the same credential. Creating this object
 * never enables an account or confirms possession of a device.
 */
final readonly class Enrollment implements JsonSerializable
{
    use RedactsSensitiveData;

    public EnrollmentUri $uri;
    public ?string $issuer;
    public ?string $accountName;
    public ?string $serviceId;
    public ?string $searchDomain;

    /**
     * Validate the relationship between profile, key, label and counter before encoding the URI.
     *
     * Both fresh issuance and import pass through these checks. This keeps the returned fields and the
     * URI consistent when the caller imports an existing registration.
     *
     * @internal Use a credential module or EnrollmentUriParser to obtain a registration.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Credential settings.
     * @param SharedSecret $secret Freshly issued or imported key.
     * @param string|null $issuer Optional service label. Scan forbids an issuer.
     * @param string $label Account name without a prefix, or the exact Scan service identifier.
     * @param int|null $initialCounter First HOTP position. Other profiles must omit the counter.
     * @param string|null $searchDomain Optional hostname, never a service identity or an AutoFill grant.
     *
     * @throws InvalidEnrollmentException If the supplied fields do not describe a supported registration.
     * @throws InvalidCounterException If the HOTP position is negative.
     * @throws CounterExhaustedException If the initial position has no representable successor.
     * @throws InvalidSecretException If the profile requires a different key size.
     */
    public function __construct(
        public TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
        #[\SensitiveParameter] public SharedSecret $secret,
        #[\SensitiveParameter] ?string $issuer,
        #[\SensitiveParameter] string $label,
        public ?int $initialCounter = null,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ) {
        if ($profile instanceof HotpProfile) {
            if ($initialCounter === null) {
                throw new InvalidEnrollmentException('HOTP requires an initial counter.');
            }

            CounterMatcher::assertConsumable($initialCounter);
        } elseif ($initialCounter !== null) {
            throw new InvalidEnrollmentException('Only HOTP accepts an initial counter.');
        }

        SecretLengthPolicy::validateForProfile($secret, $profile);

        if ($profile === ChallengeProfile::ScanV1) {
            if ($issuer !== null || !ScanPayloadCodec::isIdentifier($label)) {
                throw new InvalidEnrollmentException('Scan requires an exact service identifier without issuer.');
            }

            $this->issuer = null;
            $this->accountName = null;
            $this->serviceId = $label;
        } else {
            $this->issuer = $issuer === null ? null : LabelNormalizer::normalize($issuer);
            $this->accountName = LabelNormalizer::normalize($label);
            $this->serviceId = null;
        }

        $this->searchDomain = $searchDomain === null ? null : LabelNormalizer::searchDomain($searchDomain);
        $this->uri = EnrollmentUriEncoder::encode($this);
    }
}
