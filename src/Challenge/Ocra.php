<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Challenge\OcraQn08Calculator;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Verify eight-digit questions using the OCRA-1:HOTP-SHA1-6:QN08 suite.
 *
 * The suite authenticates the question itself. The service determines its lifetime, which action it
 * represents and whether that action has already been approved.
 */
final readonly class Ocra
{
    use ProvisionsCredentials;

    /**
     * Identify the fixed OCRA suite used for numeric questions.
     *
     * @return ChallengeProfile The QN08 policy, including the 20-byte key requirement.
     */
    public function profile(): ChallengeProfile
    {
        return ChallengeProfile::OcraQn08;
    }

    /**
     * Issue a fresh key and encode the fixed OCRA suite in a device registration link.
     *
     * @param string $issuer Service name shown in the device account list.
     * @param string $accountName Account label without the issuer prefix.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The secret and canonical iexauth link for this device.
     *
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If key issuance fails.
     */
    public function enroll(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $accountName,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return new Enrollment(
            profile: $this->profile(),
            secret: $this->generateSecret(),
            issuer: $issuer,
            label: $accountName,
            searchDomain: $searchDomain,
        );
    }

    /**
     * Compare an answer with the original question while preserving both decimal widths.
     *
     * The caller must select the question from the intended pending operation. A successful check does
     * not consume it or authorize an action by itself.
     *
     * @param SharedSecret $secret Key for the enrolled OCRA device.
     * @param string $question Original eight ASCII digits, including leading zeros.
     * @param string $response The six-digit answer entered by the user.
     *
     * @return bool True only when both fields have the required format and the answer matches.
     *
     * @throws InvalidSecretException If the supplied key is not exactly 20 bytes.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $question,
        #[\SensitiveParameter] string $response,
    ): bool {
        SecretLengthPolicy::validateForProfile($secret, $this->profile());

        if (strlen($response) !== 6 || preg_match('/\A[0-9]{8}\z/', $question) !== 1) {
            return false;
        }

        $expected = OcraQn08Calculator::response($secret, $question);

        return hash_equals($expected, $response);
    }

    /**
     * Issue a QN08 credential using the original enrollment method name.
     *
     * @see self::enroll()
     *
     * @param string $issuer Service name shown in the device account list.
     * @param string $accountName Account label without the issuer prefix.
     * @param string|null $searchDomain Optional hostname for local search. Omit for a standard link.
     *
     * @return Enrollment The secret and canonical iexauth link for this device.
     *
     * @throws InvalidEnrollmentException If the label or optional search domain is invalid.
     * @throws CodeGenerationException If key issuance fails.
     */
    public function createEnrollment(
        #[\SensitiveParameter] string $issuer,
        #[\SensitiveParameter] string $accountName,
        #[\SensitiveParameter] ?string $searchDomain = null,
    ): Enrollment {
        return $this->enroll($issuer, $accountName, $searchDomain);
    }

    /**
     * Compare a QN08 reply supplied with the original named response argument.
     *
     * @see self::verify()
     *
     * @param SharedSecret $secret Key for the enrolled OCRA device.
     * @param string $question Original eight ASCII digits, including leading zeros.
     * @param string $submittedResponse The six-digit answer entered by the user.
     *
     * @return bool True only when both fields have the required format and the answer matches.
     *
     * @throws InvalidSecretException If the supplied key is not exactly 20 bytes.
     */
    #[\NoDiscard]
    public function verifyResponse(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $question,
        #[\SensitiveParameter] string $submittedResponse,
    ): bool {
        return $this->verify(
            secret: $secret,
            question: $question,
            response: $submittedResponse,
        );
    }
}
