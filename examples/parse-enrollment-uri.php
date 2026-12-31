<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\TotpProfile;

require dirname(__DIR__) . '/vendor/autoload.php';

/*
 * Select the expected settings from a trusted device record. The public
 * test URI uses six digits, SHA-1 and a 30-second period. A plus sign in
 * this label must stay a plus sign when the parser decodes the URI.
 */
$auth = new Authenticator();
$storedProfile = TotpProfile::compatible();
$link = 'otpauth://totp/Example:demo%2Bprimary?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example';

$registration = $auth->forProfile($storedProfile)->import(uri: $link);

if ($registration->issuer !== 'Example' || $registration->accountName !== 'demo+primary') {
    throw new RuntimeException('The imported identity differs from the intended account.');
}

/*
 * A migration can contain more than one profile. Validate the entire list
 * before accepting any entry. The host still checks each account binding
 * and looks up the live HOTP counter separately from the initial position.
 */
$counter = $auth->hotp->enroll(
    issuer: 'Example',
    accountName: 'demo+counter',
    initialCounter: 3,
);

$batch = $auth->enrollment->parseBatch([$link, $counter->uri->reveal()]);

if (count($batch) !== 2 || $batch[1]->initialCounter !== 3) {
    throw new RuntimeException('The batch did not preserve its counter registration.');
}

echo "Imported a known TOTP profile and inspected a two-device batch.\n";
