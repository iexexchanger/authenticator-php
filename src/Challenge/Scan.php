<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Challenge\ScanPayloadCodec;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Internal\Otp\HmacOtpCalculator;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Prepare reviewable operations and compare device responses for an iEX Scan registration.
 *
 * Payments use IEX-SIGN-1. Withdrawals, changes to payout destinations, security settings and role
 * changes use IEX-SIGN-2. Each issued payload has its own nonce, even when the business fields are
 * identical.
 */
final readonly class Scan
{
    use ProvisionsCredentials;

    /**
     * Identify the registration format shared by the supported Scan operations.
     *
     * @return ChallengeProfile The Scan v1 policy, including the 32-byte key requirement.
     */
    public function profile(): ChallengeProfile
    {
        return ChallengeProfile::ScanV1;
    }

    /**
     * Bind a new Scan credential to a service identifier understood by the device.
     *
     * The service ID is the entire registration label. An account prefix or a separate issuer field
     * would make it ambiguous which service the device should accept.
     *
     * @param string $serviceId Exact service identifier, from 1 to 96 supported ASCII characters.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The Scan setup URI and the newly issued key.
     *
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If the operating system cannot generate the key.
     */
    public function enroll(
        #[\SensitiveParameter] string $serviceId,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return new Enrollment(
            profile: $this->profile(),
            secret: $this->generateSecret(),
            issuer: null,
            label: $serviceId,
            searchDomain: $searchDomain,
        );
    }

    /**
     * Prepare a PAY request using the original IEX-SIGN-1 payment format.
     *
     * The decimal spelling is part of the message. Keep the precision selected for the payment when
     * recording and verifying the issued operation.
     *
     * @param ScanContext $context Issuing service, trusted time and exclusive deadline.
     * @param string $amount Positive decimal amount with up to 18 fractional digits.
     * @param string $asset Uppercase asset symbol, from 2 to 12 ASCII letters.
     * @param string $recipient Complete payment recipient identifier.
     *
     * @return ScanChallenge A new request with its own nonce, ready for local QR rendering.
     *
     * @throws InvalidChallengeException If the operation cannot be represented exactly in the Scan format.
     * @throws CodeGenerationException If the operating system cannot supply the nonce.
     */
    public function forPayment(
        #[\SensitiveParameter] ScanContext $context,
        #[\SensitiveParameter] string $amount,
        string $asset,
        #[\SensitiveParameter] string $recipient,
    ): ScanChallenge {
        return ScanPayloadCodec::issue(
            context: $context,
            action: 'PAY',
            value: $amount,
            unit: $asset,
            target: $recipient,
        );
    }

    /**
     * Request confirmation of an outbound transfer using IEX-SIGN-2.
     *
     * The device displays a withdrawal as a distinct action, even when its amount and destination also
     * form a valid payment.
     *
     * @param ScanContext $context Issuing service, trusted time and exclusive deadline.
     * @param string $amount Exact positive decimal amount to withdraw.
     * @param string $asset Uppercase asset symbol displayed to the user.
     * @param string $destination Full withdrawal destination without abbreviation.
     *
     * @return ScanChallenge A new request with its own nonce, ready for local QR rendering.
     *
     * @throws InvalidChallengeException If the operation cannot be represented exactly in the Scan format.
     * @throws CodeGenerationException If the operating system cannot supply the nonce.
     */
    public function forWithdrawal(
        #[\SensitiveParameter] ScanContext $context,
        #[\SensitiveParameter] string $amount,
        string $asset,
        #[\SensitiveParameter] string $destination,
    ): ScanChallenge {
        return ScanPayloadCodec::issue(
            context: $context,
            action: 'WITHDRAW',
            value: $amount,
            unit: $asset,
            target: $destination,
        );
    }

    /**
     * Prepare a request to replace the destination used for future payouts.
     *
     * The operation binds the destination type and the full new address. It carries no transfer
     * amount.
     *
     * @param ScanContext $context Issuing service, trusted time and exclusive deadline.
     * @param DestinationType $type The destination category shown on the device.
     * @param string $destination Proposed IBAN or wallet identifier in its final form.
     *
     * @return ScanChallenge A new request with its own nonce, ready for local QR rendering.
     *
     * @throws InvalidChallengeException If the operation cannot be represented exactly in the Scan format.
     * @throws CodeGenerationException If the operating system cannot supply the nonce.
     */
    public function forPayoutDestinationChange(
        #[\SensitiveParameter] ScanContext $context,
        DestinationType $type,
        #[\SensitiveParameter] string $destination,
    ): ScanChallenge {
        return ScanPayloadCodec::issue(
            context: $context,
            action: 'PAYOUT',
            value: 'SET',
            unit: $type->value,
            target: $destination,
        );
    }

    /**
     * Ask the user to confirm a change to an account protection setting.
     *
     * The target is always the service in the issuance context. The caller cannot substitute an
     * unrelated account or service as the operation target.
     *
     * @param ScanContext $context Issuing service, trusted time and exclusive deadline.
     * @param SecurityAction $action Whether to enable or disable the selected feature.
     * @param SecurityFeature $feature The account protection setting being changed.
     *
     * @return ScanChallenge A new request with its own nonce, ready for local QR rendering.
     *
     * @throws InvalidChallengeException If the operation cannot be represented exactly in the Scan format.
     * @throws CodeGenerationException If the operating system cannot supply the nonce.
     */
    public function forSecurityChange(
        #[\SensitiveParameter] ScanContext $context,
        SecurityAction $action,
        SecurityFeature $feature,
    ): ScanChallenge {
        return ScanPayloadCodec::issue(
            context: $context,
            action: 'SECURITY',
            value: $action->value,
            unit: $feature->value,
            target: $context->serviceId,
        );
    }

    /**
     * Prepare a request to grant or revoke a role for a specific user.
     *
     * Both the role and the affected user appear in the authenticated payload. The service is
     * responsible for deciding whether the requester may change that role.
     *
     * @param ScanContext $context Issuing service, trusted time and exclusive deadline.
     * @param RoleAction $action The direction of the change.
     * @param AdminRole $role The role to grant or revoke.
     * @param string $userId Exact identifier of the affected user.
     *
     * @return ScanChallenge A new request with its own nonce, ready for local QR rendering.
     *
     * @throws InvalidChallengeException If the operation cannot be represented exactly in the Scan format.
     * @throws CodeGenerationException If the operating system cannot supply the nonce.
     */
    public function forRoleChange(
        #[\SensitiveParameter] ScanContext $context,
        RoleAction $action,
        AdminRole $role,
        #[\SensitiveParameter] string $userId,
    ): ScanChallenge {
        return ScanPayloadCodec::issue(
            context: $context,
            action: 'ADMIN',
            value: $action->value,
            unit: $role->value,
            target: $userId,
        );
    }

    /**
     * Verify the response over the byte sequence presented for review on the device.
     *
     * The service supplies the original payload and independently selects the expected service ID. The
     * SDK checks the operation schema and deadline before comparing the response. Matching leaves the
     * operation and its acceptance state untouched.
     *
     * @param SharedSecret $secret Key belonging to the original Scan registration.
     * @param string $originalPayload Exact issued bytes, preserving amount precision and the original nonce.
     * @param string $expectedServiceId Service identifier taken from the trusted registration.
     * @param string $response Eight decimal digits returned by the device.
     * @param int $unixSeconds Current trusted Unix second at verification time.
     *
     * @return bool False for a malformed, expired or unrelated request, or for a response mismatch.
     *
     * @throws InvalidSecretException If the supplied Scan key is not exactly 32 bytes.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $originalPayload,
        #[\SensitiveParameter] string $expectedServiceId,
        #[\SensitiveParameter] string $response,
        int $unixSeconds,
    ): bool {
        SecretLengthPolicy::validateForProfile($secret, $this->profile());

        if (strlen($response) !== 8) {
            return false;
        }

        if (!ScanPayloadCodec::accepts($originalPayload, $expectedServiceId, $unixSeconds)) {
            return false;
        }

        $expected = HmacOtpCalculator::forMessage(
            secret: $secret,
            message: $originalPayload,
            algorithm: HmacAlgorithm::Sha256,
            digits: 8,
        );

        return hash_equals($expected, $response);
    }

    /**
     * Create a service-specific Scan registration using the original enrollment method name.
     *
     * @see self::enroll()
     *
     * @param string $serviceId Exact service identifier, from 1 to 96 supported ASCII characters.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The Scan setup URI and the newly issued key.
     *
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If the operating system cannot generate the key.
     */
    public function createEnrollment(
        #[\SensitiveParameter] string $serviceId,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return $this->enroll($serviceId, $searchDomain);
    }

    /**
     * Check the original operation bytes using the original named response argument.
     *
     * @see self::verify()
     *
     * @param SharedSecret $secret Key belonging to the original Scan registration.
     * @param string $originalPayload Exact issued bytes, preserving amount precision and the original nonce.
     * @param string $expectedServiceId Service identifier taken from the trusted registration.
     * @param string $submittedResponse Eight decimal digits returned by the device.
     * @param int $unixSeconds Current trusted Unix second at verification time.
     *
     * @return bool False for a malformed, expired or unrelated request, or for a response mismatch.
     *
     * @throws InvalidSecretException If the supplied Scan key is not exactly 32 bytes.
     */
    #[\NoDiscard]
    public function verifyResponse(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $originalPayload,
        #[\SensitiveParameter] string $expectedServiceId,
        #[\SensitiveParameter] string $submittedResponse,
        int $unixSeconds,
    ): bool {
        return $this->verify(
            secret: $secret,
            originalPayload: $originalPayload,
            expectedServiceId: $expectedServiceId,
            response: $submittedResponse,
            unixSeconds: $unixSeconds,
        );
    }
}
