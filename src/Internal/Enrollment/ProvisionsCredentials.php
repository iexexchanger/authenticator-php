<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUriParser;
use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Internal\RandomBytes;
use IEXExchanger\Authenticator\Internal\Secret\SecretLengthPolicy;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Use the same module settings to issue independent keys and restore existing registrations.
 *
 * Each module declares its own enrollment arguments, such as a service ID or a starting counter.
 * The two operations shared here depend only on the immutable credential profile.
 *
 * @internal
 */
trait ProvisionsCredentials
{
    /**
     * Identify the protocol and settings selected when the caller constructed this module.
     *
     * @return TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile Trusted configuration.
     */
    abstract public function profile(): TotpProfile|HotpProfile|MixedCodeProfile|LetterCodeProfile|ChallengeProfile;

    /**
     * Issue a standalone key without constructing a registration link.
     *
     * Every call obtains fresh random bytes. Use enroll() instead when a device needs a
     * setup URI and a manual key for the same credential. The module retains neither.
     *
     * @return SharedSecret A new binary key of the size required for this profile.
     *
     * @throws CodeGenerationException If the operating system cannot supply secure randomness.
     */
    final public function generateSecret(): SharedSecret
    {
        $byteLength = SecretLengthPolicy::issuanceBytes($this->profile());
        $keyBytes = RandomBytes::generate($byteLength);

        return new SharedSecret($keyBytes);
    }

    /**
     * Restore a registration under the module's trusted profile without rotating its key.
     *
     * The protocol and encoded parameters must agree. The selected key policy still applies
     * even when the URI cannot express it. The caller must check the account or Scan service
     * identity and preserve any more recent application state, including the HOTP counter.
     *
     * @param string $uri Complete setup link for a previously provisioned credential.
     *
     * @return Enrollment Validated registration with the original key, label and initial counter.
     *
     * @throws InvalidEnrollmentException If the link is malformed or conflicts with the selected profile.
     */
    final public function import(#[\SensitiveParameter] string $uri): Enrollment
    {
        $parser = new EnrollmentUriParser();

        return $parser->parse($uri, expectedProfile: $this->profile());
    }
}
