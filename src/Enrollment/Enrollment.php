<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Challenge\ScanRules;
use IEXExchanger\Authenticator\Internal\Enrollment\LabelNormalizer;
use IEXExchanger\Authenticator\Internal\Enrollment\LinkCodec;
use IEXExchanger\Authenticator\Internal\Enrollment\SearchDomain;
use IEXExchanger\Authenticator\Internal\RedactsSensitiveData;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Internal\Verification\CounterRange;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use JsonSerializable;

/**
 * A pending device registration with matching manual and QR representations.
 *
 * Issuance and import converge here. An ordinary account exposes a normalized
 * name and optional issuer. A Scan credential exposes its exact service ID.
 * Only HOTP carries an initial counter. The host confirms possession separately
 * before associating the registration with an authenticated account.
 */
final readonly class Enrollment implements JsonSerializable
{
    use RedactsSensitiveData;

    public ?string $issuer;
    public ?string $accountName;
    public ?string $serviceId;
    public ?string $searchDomain;
    public EnrollmentUri $uri;

    /**
     * Validate the credential, moving factor and identity before deriving the setup URI.
     *
     * The profile is already selected by the issuing resource or import policy.
     * Optional domain metadata affects local search only. It cannot substitute
     * for the issuer or change a service identifier.
     *
     * @internal Obtain a registration through a credential resource or the enrollment link reader.
     *
     * @param TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile Effective policy.
     * @param SharedSecret $secret Binary credential generated for this device or restored from a link.
     * @param string|null $issuer Service label for an account, absent for a Scan registration.
     * @param string $label Account name without a prefix, or the exact service ID for Scan.
     * @param int|null $initialCounter First HOTP position, including zero, or null for other protocols.
     * @param string|null $searchDomain Optional hostname for local account search.
     *
     * @throws InvalidEnrollmentException If identity, domain, counter presence or URI size is invalid.
     * @throws InvalidSecretException If the key does not satisfy the profile's byte policy.
     * @throws InvalidCounterException If the starting counter is negative.
     * @throws CounterExhaustedException If the starting counter has no representable successor.
     */
    public function __construct(
        public TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile $profile,
        #[\SensitiveParameter] public SharedSecret $secret,
        #[\SensitiveParameter] ?string $issuer,
        #[\SensitiveParameter] string $label,
        public ?int $initialCounter = null,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ) {
        SecretLengthPolicy::validateForProfile($secret, $profile);

        $usesCounter = $profile instanceof HotpProfile;

        if ($usesCounter && $initialCounter === null) {
            throw new InvalidEnrollmentException('HOTP requires an initial counter.');
        }

        if ($initialCounter !== null) {
            if (!$usesCounter) {
                throw new InvalidEnrollmentException('Only HOTP accepts an initial counter.');
            }

            CounterRange::assertConsumable($initialCounter);
        }

        if ($profile === ChallengeProfile::ScanV1) {
            if ($issuer !== null || !ScanRules::isIdentifier($label)) {
                throw new InvalidEnrollmentException('Scan requires a service identifier without an issuer.');
            }

            $this->issuer = null;
            $this->accountName = null;
            $this->serviceId = $label;
        } else {
            $this->issuer = $issuer === null ? null : LabelNormalizer::normalize($issuer);
            $this->accountName = LabelNormalizer::normalize($label);
            $this->serviceId = null;
        }

        $this->searchDomain = $searchDomain === null ? null : SearchDomain::normalize($searchDomain);
        $this->uri = LinkCodec::write($this);
    }
}
