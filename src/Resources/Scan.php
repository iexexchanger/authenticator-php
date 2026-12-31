<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Challenge\AdminRole;
use IEXExchanger\Authenticator\Challenge\DestinationType;
use IEXExchanger\Authenticator\Challenge\RoleAction;
use IEXExchanger\Authenticator\Challenge\ScanChallenge;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Challenge\SecurityAction;
use IEXExchanger\Authenticator\Challenge\SecurityFeature;
use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Challenge\ChallengeResponse;
use IEXExchanger\Authenticator\Internal\Challenge\ScanEnvelope;
use IEXExchanger\Authenticator\Internal\Challenge\ScanOperation;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Prepare a single device review and compare the answer with the saved Scan request.
 *
 * Choose the method that describes the intended operation. Each call selects a fixed
 * action schema, draws its own nonce and returns a complete payload. Keep that payload
 * with the pending operation so verification uses exactly the bytes shown to the user.
 */
final readonly class Scan
{
    use ProvisionsCredentials;

    /**
     * Identify the credential policy shared by all supported operation types.
     *
     * The Scan enrollment stays the same when a request uses a different IEX-SIGN
     * message version. The operation determines its version independently.
     *
     * @return ChallengeProfile The Scan v1 profile requiring a 32-byte key.
     */
    public function profile(): ChallengeProfile
    {
        return ChallengeProfile::ScanV1;
    }

    /**
     * Issue a device registration bound to one exact service identifier.
     *
     * The identifier becomes the entire label. Preserve that value in the enrollment
     * record separately from any friendly name or optional domain used by search.
     *
     * @param string $serviceId One through 96 supported ASCII bytes recognized by the device.
     * @param string|null $searchDomain Optional hostname for local account discovery.
     *
     * @return Enrollment Pending key and device setup link associated with this service.
     *
     * @throws InvalidEnrollmentException If the service identifier or search domain is invalid.
     * @throws CodeGenerationException If no fresh registration key is available.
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
     * Prepare a PAY request for the IEX-SIGN-1 review screen.
     *
     * Amounts are authenticated as text. For example, a payment recorded with four
     * fractional digits must keep those digits throughout presentation and verification.
     *
     * @param ScanContext $context Enrolled service and host-selected exclusive deadline.
     * @param string $amount Positive decimal text with up to 18 digits on either side of the point.
     * @param string $asset Two through twelve uppercase ASCII letters.
     * @param string $recipient Complete identifier of the intended recipient.
     *
     * @return ScanChallenge One payment request containing an independent nonce.
     *
     * @throws InvalidChallengeException If any field exceeds the supported payment grammar.
     * @throws CodeGenerationException If the nonce cannot be issued.
     */
    public function forPayment(
        #[\SensitiveParameter] ScanContext $context,
        #[\SensitiveParameter] string $amount,
        #[\SensitiveParameter] string $asset,
        #[\SensitiveParameter] string $recipient,
    ): ScanChallenge {
        return ScanEnvelope::issue(
            context: $context,
            operation: ScanOperation::Payment,
            instruction: $amount,
            unit: $asset,
            target: $recipient,
        );
    }

    /**
     * Request review of a withdrawal from the account associated with this device.
     *
     * A withdrawal has its own version and display instruction. Preserve the full
     * destination and decimal precision when linking the request to a pending transfer.
     *
     * @param ScanContext $context Issuing service and permitted review interval.
     * @param string $amount Positive decimal text with up to 18 integer and 18 fractional digits.
     * @param string $asset Exact uppercase asset symbol displayed on the device.
     * @param string $destination Full withdrawal address in the supported identifier alphabet.
     *
     * @return ScanChallenge A WITHDRAW request in the IEX-SIGN-2 format.
     *
     * @throws InvalidChallengeException If the amount, asset or destination cannot be displayed exactly.
     * @throws CodeGenerationException If a fresh request nonce is unavailable.
     */
    public function forWithdrawal(
        #[\SensitiveParameter] ScanContext $context,
        #[\SensitiveParameter] string $amount,
        #[\SensitiveParameter] string $asset,
        #[\SensitiveParameter] string $destination,
    ): ScanChallenge {
        return ScanEnvelope::issue(
            context: $context,
            operation: ScanOperation::Withdrawal,
            instruction: $amount,
            unit: $asset,
            target: $destination,
        );
    }

    /**
     * Ask the device to review the new address used for future payouts.
     *
     * The SET instruction binds both the destination category and proposed value.
     * The service remains responsible for checking whether that address is usable.
     *
     * @param ScanContext $context Service and deadline for this pending change.
     * @param DestinationType $type Address category to present on the review screen.
     * @param string $destination Complete IBAN or wallet identifier in its final spelling.
     *
     * @return ScanChallenge A PAYOUT request in the IEX-SIGN-2 format.
     *
     * @throws InvalidChallengeException If the destination cannot fit the device grammar.
     * @throws CodeGenerationException If the request nonce cannot be generated.
     */
    public function forPayoutDestinationChange(
        #[\SensitiveParameter] ScanContext $context,
        DestinationType $type,
        #[\SensitiveParameter] string $destination,
    ): ScanChallenge {
        return ScanEnvelope::issue(
            context: $context,
            operation: ScanOperation::PayoutDestination,
            instruction: 'SET',
            unit: $type->value,
            target: $destination,
        );
    }

    /**
     * Present a change to a specific account protection setting.
     *
     * The target is fixed to the service that issued this request. Naming the desired
     * end state keeps the request meaningful even if the current setting changes.
     *
     * @param ScanContext $context Enrolled service and exclusive deadline.
     * @param SecurityAction $action Desired end state of the selected protection.
     * @param SecurityFeature $feature Setting the user will review.
     *
     * @return ScanChallenge A SECURITY request addressed to the originating service.
     *
     * @throws InvalidChallengeException If the selected fields cannot form a complete request.
     * @throws CodeGenerationException If a fresh nonce is unavailable.
     */
    public function forSecurityChange(
        #[\SensitiveParameter] ScanContext $context,
        SecurityAction $action,
        SecurityFeature $feature,
    ): ScanChallenge {
        return ScanEnvelope::issue(
            context: $context,
            operation: ScanOperation::Security,
            instruction: $action->value,
            unit: $feature->value,
            target: $context->serviceId,
        );
    }

    /**
     * Request confirmation of a grant or revocation for a specific user.
     *
     * The affected user, role and direction of change appear together on the device.
     * The host must authorize the acting account before issuing the review request.
     *
     * @param ScanContext $context Issuing service and exclusive review deadline.
     * @param RoleAction $action Whether the requested operation grants or revokes the role.
     * @param AdminRole $role Supported role to show to the reviewer.
     * @param string $userId Full identifier of the user whose access would change.
     *
     * @return ScanChallenge An ADMIN request authenticated as one operation.
     *
     * @throws InvalidChallengeException If the user identifier is outside the supported alphabet or length.
     * @throws CodeGenerationException If the nonce cannot be generated.
     */
    public function forRoleChange(
        #[\SensitiveParameter] ScanContext $context,
        RoleAction $action,
        AdminRole $role,
        #[\SensitiveParameter] string $userId,
    ): ScanChallenge {
        return ScanEnvelope::issue(
            context: $context,
            operation: ScanOperation::Role,
            instruction: $action->value,
            unit: $role->value,
            target: $userId,
        );
    }

    /**
     * Compare an answer to a still-eligible request recovered from the host's pending state.
     *
     * Resolve the expected service from the trusted enrollment record. Supply the exact
     * original payload and a fresh trusted timestamp. A successful comparison can repeat,
     * so the host must consume the request atomically with its business operation.
     *
     * @param SharedSecret $secret Key held for the original Scan registration.
     * @param string $originalPayload Unchanged bytes including action, amount, nonce and deadline.
     * @param string $expectedServiceId Independently selected service identifier for this credential.
     * @param string $response Eight decimal digits submitted by the user.
     * @param int $unixSeconds Trusted whole Unix second at verification time.
     *
     * @return bool False if the operation is malformed, unrelated, expired or answered incorrectly.
     *
     * @throws CodeGenerationException If the response calculation cannot decode the selected digest word.
     * @throws InvalidSecretException If the registration key does not contain exactly 32 bytes.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $originalPayload,
        #[\SensitiveParameter] string $expectedServiceId,
        #[\SensitiveParameter] string $response,
        int $unixSeconds,
    ): bool {
        $message = ScanEnvelope::message($originalPayload, $expectedServiceId, $unixSeconds);

        return ChallengeResponse::matches(
            profile: $this->profile(),
            secret: $secret,
            message: $message,
            response: $response,
        );
    }
}
