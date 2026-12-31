<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Resources;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Internal\Challenge\ChallengeResponse;
use IEXExchanger\Authenticator\Internal\Challenge\OcraQuestion;
use IEXExchanger\Authenticator\Internal\Enrollment\ProvisionsCredentials;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Enroll devices and verify answers for the OCRA-1:HOTP-SHA1-6:QN08 suite.
 *
 * The application chooses an eight-digit question for a specific pending action. It must
 * retain the question with that action and decide how long the question remains eligible.
 * This resource retains neither a device key nor a list of outstanding questions.
 */
final readonly class Ocra
{
    use ProvisionsCredentials;

    /**
     * Select the same suite for import, fresh key issuance and answer comparison.
     *
     * Its URI authority identifies QN08 unambiguously. A registration for another
     * challenge format cannot supply the key policy for this resource.
     *
     * @return ChallengeProfile The fixed OCRA profile requiring a 20-byte device key.
     */
    public function profile(): ChallengeProfile
    {
        return ChallengeProfile::OcraQn08;
    }

    /**
     * Issue a new OCRA registration for the account shown on the device.
     *
     * A second enrollment creates an independent key. Use the original registration
     * throughout setup and confirm possession before enabling the credential.
     *
     * @param string $issuer Service name shown in the user's account list.
     * @param string $accountName Account label without an issuer prefix.
     * @param string|null $searchDomain Optional hostname used for local search on the device.
     *
     * @return Enrollment Pending credential and the setup link carrying that same key.
     *
     * @throws InvalidEnrollmentException If the display labels or search domain are invalid.
     * @throws CodeGenerationException If a fresh key cannot be issued.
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
     * Compare the answer to the original question retrieved from trusted application state.
     *
     * Both arguments retain their exact display widths, including leading zeros. Two calls
     * with identical inputs can both succeed. Atomically consume the outstanding question
     * with its associated action before acting on a match.
     *
     * @param SharedSecret $secret Key of the enrolled device assigned to this action.
     * @param string $question Eight decimal digits originally presented by the issuer.
     * @param string $response Six decimal digits returned by the device.
     *
     * @return bool False for an invalid question or an answer that does not match.
     *
     * @throws CodeGenerationException If the response calculation cannot decode the selected digest word.
     * @throws InvalidSecretException If the supplied key does not contain exactly 20 bytes.
     */
    #[\NoDiscard]
    public function verify(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $question,
        #[\SensitiveParameter] string $response,
    ): bool {
        return ChallengeResponse::matches(
            profile: $this->profile(),
            secret: $secret,
            message: OcraQuestion::message($question),
            response: $response,
        );
    }
}
