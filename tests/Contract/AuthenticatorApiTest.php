<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Plugins\Qr\QrCodeRenderer;
use IEXExchanger\Authenticator\Verification\CounterBasedCodeVerifier;
use IEXExchanger\Authenticator\Verification\TimeBasedCodeVerifier;
use PHPUnit\Framework\TestCase;

/**
 * Exercise independently configured modules obtained from a single entry point.
 *
 * These checks protect long-lived application processes from accidental sharing of profile settings,
 * counters or previously supplied verification results.
 */
final class AuthenticatorApiTest extends TestCase
{
    /**
     * Interleave two profiles and confirm that the earlier module retains its original settings.
     *
     * A prior step is supplied for exactly one call. Repeating the original comparison must still
     * match because the SDK has no implicit history.
     *
     * @return void
     */
    public function testProfilesRemainIsolatedAcrossCalls(): void
    {
        $authenticator = new Authenticator();
        $compatible = $authenticator->totp()->compatible();
        $iex = $authenticator->totp()->iex();
        $standardKey = $authenticator->secrets()->fromBytes('12345678901234567890');
        $iexKey = $authenticator->secrets()->fromBytes('12345678901234567890123456789012');

        self::assertInstanceOf(TimeBasedCodeVerifier::class, $compatible);
        self::assertInstanceOf(TimeBasedCodeVerifier::class, $iex);
        self::assertInstanceOf(TimeBasedCodeVerifier::class, $authenticator->mixedCodes());
        self::assertInstanceOf(TimeBasedCodeVerifier::class, $authenticator->letterCodes());
        self::assertInstanceOf(CounterBasedCodeVerifier::class, $authenticator->hotp());
        self::assertInstanceOf(QrCodeRenderer::class, $authenticator->qrCodes());

        self::assertSame(1, $iex->matchCode($iexKey, '46119246', 59)?->matchedStep);
        self::assertSame(0, $compatible->matchCode($standardKey, '755224', 0)?->matchedStep);
        self::assertNull($iex->matchCode($iexKey, '46119246', 59, 1));
        $repeated = $iex->matchCode($iexKey, '46119246', 59);
        self::assertSame(1, $repeated->matchedStep);
    }
}
