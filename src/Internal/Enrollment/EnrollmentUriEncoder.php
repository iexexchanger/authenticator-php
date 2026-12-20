<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Enrollment;

use IEXExchanger\Authenticator\Enrollment\Enrollment;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;

/**
 * Write a canonical registration link for the selected credential profile.
 *
 * Encode the issuer and account separately. The colon joining them is the only unescaped label
 * separator. Standard profiles include their effective defaults for reliable manual setup.
 *
 * @internal
 */
final class EnrollmentUriEncoder
{
    /**
     * Serialize the validated enrollment fields into a single registration URI.
     *
     * HOTP includes an explicit starting counter, including zero. Text profiles include their width.
     * Challenge profiles use the parameters defined by their versioned scheme.
     *
     * @param Enrollment $enrollment Validated profile, label and key from the enrollment constructor.
     *
     * @return EnrollmentUri The sensitive URI ready for local rendering or explicit export.
     *
     * @throws InvalidEnrollmentException If the resulting URI exceeds the supported import limit.
     */
    public static function encode(#[\SensitiveParameter] Enrollment $enrollment): EnrollmentUri
    {
        $profile = $enrollment->profile;
        $labelText = $enrollment->accountName ?? $enrollment->serviceId;

        if ($labelText === null) {
            throw new InvalidEnrollmentException('Missing registration label.');
        }

        $label = rawurlencode($labelText);
        $fields = ['secret' => $enrollment->secret->revealBase32()];

        if ($enrollment->issuer !== null) {
            $label = rawurlencode($enrollment->issuer) . ':' . $label;
            $fields['issuer'] = $enrollment->issuer;
        }

        if ($profile instanceof TotpProfile) {
            $prefix = 'otpauth://totp';
            $fields['algorithm'] = strtoupper($profile->algorithm->value);
            $fields['digits'] = $profile->digits;
            $fields['period'] = $profile->periodSeconds;
        } elseif ($profile instanceof HotpProfile) {
            $prefix = 'otpauth://hotp';
            $fields['algorithm'] = 'SHA1';
            $fields['digits'] = $profile->digits;
            $fields['counter'] = $enrollment->initialCounter;
        } elseif ($profile instanceof MixedCodeProfile || $profile instanceof LetterCodeProfile) {
            $prefix = $profile instanceof MixedCodeProfile ? 'iexauth://mixed-v1' : 'iexauth://letters-v1';
            $fields['digits'] = $profile->length;
        } else {
            $prefix = 'iexauth://' . $profile->value;
        }

        if ($enrollment->searchDomain !== null) {
            $fields['iex_domain'] = $enrollment->searchDomain;
        }

        $query = http_build_query($fields, '', '&', PHP_QUERY_RFC3986);
        $uri = $prefix . '/' . $label . '?' . $query;

        if (strlen($uri) > EnrollmentFields::MAX_URI_BYTES) {
            throw new InvalidEnrollmentException('Encoded enrollment URI exceeds the limit.');
        }

        return new EnrollmentUri($uri);
    }
}
