<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Configuration;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Plugins\Qr\QrCodeRenderer;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Verification\CounterBasedCodeVerifier;
use IEXExchanger\Authenticator\Verification\TimeBasedCodeVerifier;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Exercise the SDK as a host that accepts several issuer policies in a single worker.
 *
 * Public RFC keys make the expected results independent of the implementation. The
 * worker retains its configured resources while requests carry their own replay state.
 */
final class AuthenticatorApiTest extends TestCase
{
    /**
     * Route one existing credential without changing either the worker defaults or its prior calls.
     *
     * The two accounts deliberately use different lengths and digests. Neither code may be
     * retried under the other's settings and a replay decision belongs to one invocation.
     *
     * @return void
     */
    public function testProfilesRemainIsolatedAcrossCalls(): void
    {
        $auth = new Authenticator();
        $compatible = $auth->forProfile(TotpProfile::compatible());
        $standardKey = $auth->secrets->fromBytes('12345678901234567890');
        $iexKey = $auth->secrets->fromBytes('12345678901234567890123456789012');

        self::assertInstanceOf(TimeBasedCodeVerifier::class, $compatible);
        self::assertInstanceOf(TimeBasedCodeVerifier::class, $auth->totp);
        self::assertInstanceOf(TimeBasedCodeVerifier::class, $auth->mixed);
        self::assertInstanceOf(TimeBasedCodeVerifier::class, $auth->letters);
        self::assertInstanceOf(CounterBasedCodeVerifier::class, $auth->hotp);
        self::assertInstanceOf(QrCodeRenderer::class, $auth->qr);

        self::assertSame(1, $auth->totp->verify($iexKey, '46119246', 59)?->matchedStep);
        self::assertSame(0, $compatible->verify($standardKey, '755224', 0)?->matchedStep);
        self::assertNull($auth->totp->verify($iexKey, '46119246', 59, lastAcceptedStep: 1));
        $repeated = $auth->totp->verify($iexKey, '46119246', 59);
        self::assertSame(1, $repeated->matchedStep);
    }

    /**
     * Cover every wire family, including fixed suites and two independently sized text protocols.
     *
     * A stored profile is complete. Selecting it must override the client width without
     * mutating the client or allowing a different resource to take over the request.
     *
     * @return void
     */
    public function testEachStoredProfileSelectsItsOwnResource(): void
    {
        $auth = new Authenticator(new Configuration(hotpDigits: 8, mixedLength: 6, letterLength: 7));

        foreach ([
            new HotpProfile(7),
            new MixedCodeProfile(8),
            new LetterCodeProfile(6),
            ChallengeProfile::OcraQn08,
            ChallengeProfile::ScanV1,
        ] as $profile) {
            $resource = $auth->forProfile($profile);
            self::assertSame($profile, $resource->profile());
        }

        self::assertSame(8, $auth->hotp->profile()->digits);
        self::assertSame(6, $auth->mixed->profile()->length);
        self::assertSame(7, $auth->letters->profile()->length);
    }

    /**
     * Reject invalid configuration before generating any setup data.
     *
     * The constructor must validate even the modules that the host will use only occasionally.
     * A typo in a credential width should surface when the application assembles its services.
     *
     * @return void
     */
    public function testInvalidProfileFailsAtConfigurationTime(): void
    {
        $this->expectException(InvalidProfileException::class);
        new Configuration(letterLength: 9);
    }

    /**
     * Refuse ambiguous calls that supply a policy to a generic reader.
     *
     * PHP accepts additional positional arguments to user-defined methods.
     * A dynamic caller must receive a clear error instead of silently believing
     * that a link was checked against the expected credential settings.
     *
     * @param bool $batch Select the collection reader or the single-link reader.
     *
     * @return void
     */
    #[TestWith([false], 'single URI')]
    #[TestWith([true], 'batch')]
    public function testGenericReaderRejectsAnExtraProfileArgument(bool $batch): void
    {
        $auth = new Authenticator();
        $reader = new \ReflectionMethod($auth->enrollment, $batch ? 'parseBatch' : 'parse');
        $uri = 'otpauth://totp/Example:demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

        $this->expectException(InvalidEnrollmentException::class);
        $reader->invoke($auth->enrollment, $batch ? [$uri] : $uri, TotpProfile::iex());
    }

    /**
     * A batch of values received from an untyped host can contain a non-string.
     *
     * Check the whole list before parsing its first element. A malformed item
     * must produce a domain error without disclosing the other entries.
     *
     * @return void
     */
    public function testBatchRejectsANonStringBeforeParsingAnyLink(): void
    {
        $auth = new Authenticator();
        $reader = new \ReflectionMethod($auth->enrollment, 'parseBatch');

        $this->expectException(InvalidEnrollmentException::class);
        $this->expectExceptionMessage('Each registration must be a URI string.');
        $reader->invoke($auth->enrollment, ['malformed', null]);
    }
}
