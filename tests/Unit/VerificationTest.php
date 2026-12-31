<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Unit;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Configuration;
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
use PHPUnit\Framework\Attributes\TestWith;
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
        $this->authenticator = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
        $this->secret = $this->authenticator->secrets->fromBytes('12345678901234567890');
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
        $module = $this->authenticator->totp;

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
     * Interleave independent policies at the same timestamp without changing an earlier selection.
     *
     * The public mixed-v1 and letters-v1 fixtures use a single 32-byte reference key.
     * Step one is available to each text profile independently, even when a previous
     * call explicitly marked it as consumed for another credential.
     *
     * @return void
     */
    public function testTextProfilesRespectTheirOwnWidthsAndCallerHistory(): void
    {
        $short = new Authenticator(new Configuration(mixedLength: 6, letterLength: 7));
        $standard = new Authenticator();
        $secret = $short->secrets->fromBytes('12345678901234567890123456789012');
        $window = new TimeStepWindow(pastSteps: 1);

        $current = $short->mixed->verify($secret, 'N4M5EX', 30);
        $previous = $short->letters->verify($secret, 'YBSXUBZ', 30, window: $window);
        $used = $short->mixed->verify($secret, 'N4M5EX', 30, lastAcceptedStep: 1);

        self::assertSame(1, $current?->matchedStep);
        self::assertSame(-1, $previous?->offsetSteps);
        self::assertNull($used);
        self::assertNull($standard->mixed->verify($secret, 'N4M5EX', 30));
        self::assertSame(1, $standard->letters->verify($secret, 'UKQQQSIN', 30)?->matchedStep);
        self::assertEquals($current, $short->mixed->verify($secret, 'N4M5EX', 30));
    }

    /**
     * Check a forward search across the four-byte boundary with two different HOTP widths.
     *
     * Rows 11–16 of otp.ndjson identify the neighboring counters. The application
     * must receive the successor of the match even when that counter needs five bytes.
     *
     * @return void
     */
    public function testHotpResynchronizationPreservesTheUpperCounterBytes(): void
    {
        $wide = new Authenticator(new Configuration(hotpDigits: 7));
        $first = 4_294_967_295;

        $match = $wide->hotp->verify($this->secret, '5999456', $first, lookAhead: 1);

        self::assertSame(4_294_967_296, $match?->matchedCounter);
        self::assertSame(4_294_967_297, $match->nextCounter);
        self::assertNull($this->authenticator->hotp->verify($this->secret, '5999456', $first, lookAhead: 1));
        self::assertSame($first, $wide->hotp->verify($this->secret, '7117190', $first)?->matchedCounter);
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
        $totp = $this->authenticator->totp;
        $hotp = $this->authenticator->hotp;
        $window = new TimeStepWindow(pastSteps: 1);
        $now = 910_738 * 30;

        $match = $totp->verify($this->secret, '911617', $now, window: $window);
        self::assertSame(910_738, $match?->matchedStep);
        self::assertNull($totp->verify($this->secret, '911617', $now, 910_737, $window));
        self::assertNull($hotp->verify($this->secret, '911617', 910_737, 1));
        self::assertSame(910_738, $hotp->verify($this->secret, '911617', 910_737)?->nextCounter);
    }

    /**
     * Verify signed offsets, clipping at the Unix epoch and exact matching of submitted bytes.
     *
     * @return void
     */
    public function testIndependentWindowBounds(): void
    {
        $totp = $this->authenticator->totp;
        $past = new TimeStepWindow(pastSteps: 2);
        $future = new TimeStepWindow(futureSteps: 2);

        self::assertSame(0, $totp->verify($this->secret, '755224', 0, window: $past)?->matchedStep);
        self::assertNull($totp->verify($this->secret, '755224', 0, 0));
        self::assertNull($totp->verify($this->secret, '755224', 30));
        self::assertSame(-2, $totp->verify($this->secret, '755224', 60, window: $past)?->offsetSteps);
        self::assertSame(2, $totp->verify($this->secret, '359152', 0, window: $future)?->offsetSteps);
        self::assertNull($totp->verify($this->secret, '359152', 0, window: $past));
        self::assertNull($totp->verify($this->secret, '755224', 0, 100, $future));

        foreach (['75522', "755224\n", ' 755224', '７５５２２４', '75522x', '755225'] as $invalid) {
            self::assertNull($totp->verify($this->secret, $invalid, 0));
            self::assertNull($this->authenticator->hotp->verify($this->secret, $invalid, 0));
        }
    }

    /**
     * Exclude the exhaustion marker even if the configured search window extends past it.
     *
     * The six-digit SHA-1 vector for PHP_INT_MAX is valid for standalone
     * generation. Neither a counter update nor a one-second interval at that
     * position could represent its successor. Both searches must stop earlier.
     *
     * @return void
     */
    public function testForwardSearchCannotConsumeTheExhaustionMarker(): void
    {
        $profile = new TotpProfile(algorithm: HmacAlgorithm::Sha1, digits: 6, periodSeconds: 1);
        $timed = $this->authenticator->forProfile($profile);
        $counter = $this->authenticator->hotp;
        $start = PHP_INT_MAX - 1;
        $window = new TimeStepWindow(futureSteps: 2);

        $last = $counter->generate($this->secret, PHP_INT_MAX);

        self::assertSame('181742', $last->reveal());
        self::assertNull($counter->verify($this->secret, '181742', $start, lookAhead: 10));
        self::assertNull($timed->verify($this->secret, '181742', $start, window: $window));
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
        $hotp = $this->authenticator->hotp;
        self::assertNull($hotp->verify($this->secret, '254676', 3));
        $match = $hotp->verify($this->secret, '254676', 3, 2);
        self::assertSame(5, $match?->matchedCounter);
        self::assertSame(6, $match->nextCounter);
        self::assertSame(5, $hotp->verify($this->secret, '254676', 3, 2)?->matchedCounter);

        $code = $hotp->generate($this->secret, PHP_INT_MAX - 1)->reveal();
        $last = $hotp->verify($this->secret, $code, PHP_INT_MAX - 1, 10);
        self::assertSame(PHP_INT_MAX, $last?->nextCounter);

        $this->expectException(CounterExhaustedException::class);
        self::assertNull($hotp->verify($this->secret, $code, PHP_INT_MAX));
    }

    /**
     * Clip a future window to the last complete second and reject the next incomplete interval.
     *
     * @return void
     */
    public function testWindowAtEndOfRepresentableTime(): void
    {
        $profile = new TotpProfile(algorithm: HmacAlgorithm::Sha1, digits: 6, periodSeconds: 1);
        $totp = $this->authenticator->forProfile($profile);
        $now = PHP_INT_MAX - 1;
        $frame = $totp->generate($this->secret, $now);
        self::assertSame(PHP_INT_MAX, $frame->expiresAt);
        $window = new TimeStepWindow(futureSteps: 2);
        $match = $totp->verify($this->secret, $frame->code->reveal(), $now, window: $window);
        self::assertSame($now, $match?->matchedStep);

        $this->expectException(TimeOverflowException::class);
        $totp->generate($this->secret, PHP_INT_MAX);
    }

    /**
     * Reject an otherwise valid standard key when the strict iEX profile requires 32 bytes.
     *
     * @return void
     */
    public function testIexNeverAdaptsAStandardKey(): void
    {
        $this->expectException(InvalidSecretException::class);
        (new Authenticator())->totp->generate($this->secret, 10);
    }

    /**
     * Reject a pre-epoch timestamp before integer division could map it to step zero.
     *
     * @return void
     */
    public function testNegativeTime(): void
    {
        $this->expectException(InvalidTimeException::class);
        $this->authenticator->totp->generate($this->secret, -1);
    }

    /**
     * Reject negative input before converting the counter to unsigned network byte order.
     *
     * @return void
     */
    public function testNegativeCounter(): void
    {
        $this->expectException(InvalidCounterException::class);
        $this->authenticator->hotp->generate($this->secret, -1);
    }

    /**
     * Reject a negative initial position before searching later positions for a match.
     *
     * @return void
     */
    public function testNegativeStartingCounter(): void
    {
        $hotp = $this->authenticator->hotp;

        $this->expectException(InvalidCounterException::class);
        self::assertNull($hotp->verify($this->secret, '755224', -1, 1));
    }

    /**
     * Reject an invalid forward search even when a match exists at the first counter.
     *
     * A service must correct its configuration before trying again. Treating
     * a negative value as zero or clamping a large value would hide that error.
     *
     * @param int $lookAhead Number of additional positions outside the supported range.
     *
     * @return void
     */
    #[TestWith([-1], 'negative look-ahead')]
    #[TestWith([11], 'more than ten additional positions')]
    public function testInvalidLookAhead(int $lookAhead): void
    {
        $this->expectException(InvalidProfileException::class);
        self::assertNull($this->authenticator->hotp->verify($this->secret, '755224', 0, $lookAhead));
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
