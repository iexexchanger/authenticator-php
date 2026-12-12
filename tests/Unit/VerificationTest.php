<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Unit;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Exception\TimeOverflowException;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\TimeStepWindow;
use PHPUnit\Framework\TestCase;

/**
 * Check the conditions that distinguish a usable OTP match from an ambiguous or exhausted position.
 *
 * The independent collision fixture exercises the different acceptance rules for time steps and event
 * counters.
 */
final class VerificationTest extends TestCase
{
    private Authenticator $authenticator;
    private SharedSecret $secret;

    /**
     * Create a separate facade and the public RFC 4226 key for each scenario.
     *
     * @return void
     */
    protected function setUp(): void
    {
        $this->authenticator = new Authenticator();
        $this->secret = $this->authenticator->secrets()->fromBytes('12345678901234567890');
    }

    /**
     * Compare implicit and explicit zero drift using the first two RFC 4226 moving factors.
     *
     * At second 30 the first step is over. The new step must remain eligible when the
     * previously consumed step is exactly zero. Repeating the call must have no side effect.
     *
     * @return void
     */
    public function testDefaultWindowMatchesAnExplicitZeroWindowAcrossTheFirstBoundary(): void
    {
        $module = Authenticator::totp(TotpProfile::compatible());

        foreach ([null, new TimeStepWindow()] as $window) {
            $first = $module->verify($this->secret, '755224', 29, window: $window);
            $expired = $module->verify($this->secret, '755224', 30, window: $window);
            $next = $module->verify($this->secret, '287082', 30, lastAcceptedStep: 0, window: $window);
            $repeated = $module->verify($this->secret, '287082', 30, lastAcceptedStep: 0, window: $window);

            self::assertSame(0, $first?->matchedStep);
            self::assertNull($expired);
            self::assertSame(1, $next?->matchedStep);
            self::assertEquals($next, $repeated);
            self::assertNull($module->verify($this->secret, '287082', 30, lastAcceptedStep: 1, window: $window));
        }
    }

    /**
     * Use two neighboring positions that generate the same displayed code.
     *
     * The newest eligible time step wins unless an older match was already accepted. HOTP rejects
     * multiple matches within a forward search.
     *
     * @return void
     */
    public function testCollisionRulesDifferForTimeAndCounter(): void
    {
        $totp = $this->authenticator->totp()->compatible();
        $hotp = $this->authenticator->hotp();
        $window = new TimeStepWindow(pastSteps: 1);
        $now = 910_738 * 30;

        $match = $totp->matchCode($this->secret, '911617', $now, window: $window);
        self::assertSame(910_738, $match?->matchedStep);
        self::assertNull($totp->matchCode($this->secret, '911617', $now, 910_737, $window));
        self::assertNull($hotp->matchCode($this->secret, '911617', 910_737, 1));
        self::assertSame(910_738, $hotp->matchCode($this->secret, '911617', 910_737)?->nextCounter);
    }

    /**
     * Verify signed offsets, clipping at the Unix epoch and exact matching of submitted bytes.
     *
     * @return void
     */
    public function testIndependentWindowBounds(): void
    {
        $totp = $this->authenticator->totp()->compatible();
        $past = new TimeStepWindow(pastSteps: 2);
        $future = new TimeStepWindow(futureSteps: 2);

        self::assertSame(0, $totp->matchCode($this->secret, '755224', 0, window: $past)?->matchedStep);
        self::assertNull($totp->matchCode($this->secret, '755224', 0, 0));
        self::assertNull($totp->matchCode($this->secret, '755224', 30));
        self::assertSame(-2, $totp->matchCode($this->secret, '755224', 60, window: $past)?->offsetSteps);
        self::assertSame(2, $totp->matchCode($this->secret, '359152', 0, window: $future)?->offsetSteps);
        self::assertNull($totp->matchCode($this->secret, '359152', 0, window: $past));
        self::assertNull($totp->matchCode($this->secret, '755224', 0, 100, $future));

        foreach (['75522', "755224\n", ' 755224', '７５５２２４', '75522x', '755225'] as $invalid) {
            self::assertNull($totp->matchCode($this->secret, $invalid, 0));
            self::assertNull($this->authenticator->hotp()->matchCode($this->secret, $invalid, 0));
        }
    }

    /**
     * Start before the correct counter and verify that the successor follows the actual match.
     *
     * Repeated input must produce the same result. The final consumable position advances to the
     * exhaustion marker.
     *
     * @return void
     */
    public function testHotpDoesNotAdvanceAnyImplicitState(): void
    {
        $hotp = $this->authenticator->hotp();
        self::assertNull($hotp->matchCode($this->secret, '254676', 3));
        $match = $hotp->matchCode($this->secret, '254676', 3, 2);
        self::assertSame(5, $match?->matchedCounter);
        self::assertSame(6, $match->nextCounter);
        self::assertSame(5, $hotp->matchCode($this->secret, '254676', 3, 2)?->matchedCounter);

        $code = $hotp->codeForCounter($this->secret, PHP_INT_MAX - 1)->reveal();
        $last = $hotp->matchCode($this->secret, $code, PHP_INT_MAX - 1, 10);
        self::assertSame(PHP_INT_MAX, $last?->nextCounter);

        $this->expectException(CounterExhaustedException::class);
        self::assertNull($hotp->matchCode($this->secret, $code, PHP_INT_MAX));
    }

    /**
     * Clip a future window to the last complete second and reject the next incomplete interval.
     *
     * @return void
     */
    public function testWindowAtEndOfRepresentableTime(): void
    {
        $totp = $this->authenticator->totp()->custom(HmacAlgorithm::Sha1, 6, 1);
        $now = PHP_INT_MAX - 1;
        $frame = $totp->codeAt($this->secret, $now);
        self::assertSame(PHP_INT_MAX, $frame->expiresAt);
        $window = new TimeStepWindow(futureSteps: 2);
        $match = $totp->matchCode($this->secret, $frame->code->reveal(), $now, window: $window);
        self::assertSame($now, $match?->matchedStep);

        $this->expectException(TimeOverflowException::class);
        $totp->codeAt($this->secret, PHP_INT_MAX);
    }

    /**
     * Reject an otherwise valid standard key when the strict iEX profile requires 32 bytes.
     *
     * @return void
     */
    public function testIexNeverAdaptsAStandardKey(): void
    {
        $this->expectException(InvalidSecretException::class);
        $this->authenticator->totp()->iex()->codeAt($this->secret, 10);
    }

    /**
     * Reject a pre-epoch timestamp before integer division could map it to step zero.
     *
     * @return void
     */
    public function testNegativeTime(): void
    {
        $this->expectException(InvalidTimeException::class);
        $this->authenticator->totp()->compatible()->codeAt($this->secret, -1);
    }

    /**
     * Reject negative input before converting the counter to unsigned network byte order.
     *
     * @return void
     */
    public function testNegativeCounter(): void
    {
        $this->expectException(InvalidCounterException::class);
        $this->authenticator->hotp()->codeForCounter($this->secret, -1);
    }

    /**
     * Reject a negative initial position before searching later positions for a match.
     *
     * @return void
     */
    public function testNegativeStartingCounter(): void
    {
        $hotp = $this->authenticator->hotp();

        $this->expectException(InvalidCounterException::class);
        self::assertNull($hotp->matchCode($this->secret, '755224', -1, 1));
    }

    /**
     * Reject a request for eleven extra HOTP positions instead of silently limiting the window.
     *
     * @return void
     */
    public function testExcessiveLookAhead(): void
    {
        $this->expectException(InvalidProfileException::class);
        self::assertNull($this->authenticator->hotp()->matchCode($this->secret, '755224', 0, 11));
    }

    /**
     * Reject a future allowance of three steps before comparing any codes.
     *
     * @return void
     */
    public function testExcessiveTimeWindow(): void
    {
        $this->expectException(InvalidProfileException::class);
        new TimeStepWindow(futureSteps: 3);
    }
}
