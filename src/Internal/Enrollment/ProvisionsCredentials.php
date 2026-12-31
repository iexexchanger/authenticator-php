<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Internal\RandomBytes;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Connect credential resources to the same issuance and import rules.
 *
 * Each resource defines its own enrollment input, such as an initial counter
 * or service ID. Issuance and restoration rely solely on its selected profile
 * and never need a reference back to the SDK entry point.
 *
 * @internal
 */
trait ProvisionsCredentials
{
    /**
     * Supply the issuing policy used by this resource for every credential.
     *
     * A narrower return type on each implementation keeps profile-specific
     * fields visible to callers and static analysis.
     *
     * @return TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile Trusted settings.
     */
    abstract public function profile(): TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile;

    /**
     * Generate an independent secret when the application manages its own setup format.
     *
     * Use enroll() for a complete registration. Calling this operation again
     * creates a different credential from any previously displayed link.
     *
     * @return SharedSecret Fresh binary material sized by the selected protocol.
     *
     * @throws CodeGenerationException If the operating system cannot produce secure random bytes.
     */
    final public function generateSecret(): SharedSecret
    {
        $length = $this->profile()->secretBytes();

        return new SharedSecret(RandomBytes::generate($length));
    }

    /**
     * Restore an existing registration under the resource's trusted policy.
     *
     * A setup link cannot override local key requirements. The host must
     * compare the returned identity to the intended account and preserve
     * any more recent acceptance history or counter it already holds.
     *
     * @param string $uri Complete original setup link, with its embedded secret.
     *
     * @return Enrollment Registration carrying this resource's exact profile and the imported key.
     *
     * @throws InvalidEnrollmentException If any URI field conflicts with the selected policy.
     */
    final public function import(#[\SensitiveParameter] string $uri): Enrollment
    {
        return LinkCodec::read($uri, expected: $this->profile());
    }
}
