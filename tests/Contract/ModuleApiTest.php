<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Resources\Totp;
use IEXExchanger\Authenticator\Verification\TimeStepWindow;
use PHPUnit\Framework\TestCase;

/**
 * Exercise each public module from application code without a container or shared process state.
 *
 * RFC 4226, RFC 6238 and RFC 6287 supply the fixed expected values. The text and Scan
 * cases come from the independent device fixtures shipped with the package.
 */
final class ModuleApiTest extends TestCase
{
    private const string SHA1_KEY = '12345678901234567890';
    private const string SHA256_KEY = '12345678901234567890123456789012';

    private Authenticator $auth;

    /**
     * Build a fresh client per scenario so every assertion exercises the public assembly path.
     *
     * Multiple device policies within a scenario deliberately share this client, which
     * exposes any accidental configuration changes between resource selections.
     *
     * @return void
     */
    protected function setUp(): void
    {
        $this->auth = new Authenticator();
    }

    /**
     * Check the default login path at the last second of an interval and immediately afterwards.
     *
     * @return void
     */
    public function testDefaultTotpIsReadyWithoutASecondSelector(): void
    {
        $totp = $this->auth->totp;
        $secret = $this->auth->secrets->fromBytes(self::SHA256_KEY);
        $frame = $totp->generate(secret: $secret, unixSeconds: 59);

        self::assertSame(Totp::class, $totp::class);
        self::assertSame('46119246', $frame->code->reveal());
        self::assertSame(60, $frame->expiresAt);
        self::assertSame(1, $totp->verify(secret: $secret, code: '46119246', unixSeconds: 59)?->matchedStep);
        self::assertNull($totp->verify($secret, '46119246', 60));
        self::assertNull($totp->verify($secret, '46119246', 59, lastAcceptedStep: 1));

        $lateMatch = $totp->verify(
            secret: $secret,
            code: '46119246',
            unixSeconds: 60,
            window: new TimeStepWindow(pastSteps: 1),
        );

        self::assertSame(-1, $lateMatch?->offsetSteps);
    }

    /**
     * Keep the issuer's choices isolated even when identical code widths use different key policies.
     *
     * @return void
     */
    public function testExplicitProfilesAreIndependentOfTheDefault(): void
    {
        $key = $this->auth->secrets->fromBytes(self::SHA1_KEY);
        $compatible = $this->auth->forProfile(TotpProfile::compatible());
        $custom = $this->auth->forProfile(new TotpProfile(HmacAlgorithm::Sha256, 8, 30));

        self::assertSame(0, $compatible->verify($key, '755224', 0)?->matchedStep);
        self::assertSame(8, strlen($custom->generate($key, 0)->code->reveal()));
        self::assertSame(0, $compatible->verify($key, '755224', 0)->matchedStep);

        $this->expectException(InvalidSecretException::class);
        $this->auth->totp->generate($key, 0);
    }

    /**
     * Inspect trusted settings before issuance, without generating a key or a setup link.
     *
     * A resource must retain its original policy when a different stored profile is
     * selected for another account using the same client.
     *
     * @return void
     */
    public function testProfilesAreInspectableWithoutIssuingACredential(): void
    {
        $profile = new TotpProfile(algorithm: HmacAlgorithm::Sha512, digits: 7, periodSeconds: 45);
        $module = $this->auth->forProfile($profile);
        $compatible = $this->auth->forProfile(TotpProfile::compatible());

        self::assertSame($profile, $module->profile());
        self::assertEquals(TotpProfile::compatible(), $compatible->profile());
        self::assertEquals(TotpProfile::iex(), $this->auth->totp->profile());
        self::assertSame(7, $this->auth->forProfile(new HotpProfile(7))->profile()->digits);
        self::assertSame(8, $this->auth->mixed->profile()->length);
        self::assertSame(6, $this->auth->forProfile(new LetterCodeProfile(6))->profile()->length);
        self::assertSame(ChallengeProfile::OcraQn08, $this->auth->ocra->profile());
        self::assertSame(ChallengeProfile::ScanV1, $this->auth->scan->profile());
    }

    /**
     * Bind an imported registration to its original profile, including non-default periods.
     *
     * @return void
     */
    public function testEnrollmentAndImportPreserveTheSelectedProfile(): void
    {
        $profile = new TotpProfile(algorithm: HmacAlgorithm::Sha512, digits: 7, periodSeconds: 45);
        $totp = $this->auth->forProfile($profile);
        $registration = $totp->enroll(issuer: 'Example', accountName: 'team@example.test');
        $imported = $this->auth->enrollment->parse($registration->uri->reveal());

        self::assertInstanceOf(TotpProfile::class, $imported->profile);
        self::assertEquals($profile, $imported->profile);
        $restored = $this->auth->forProfile($imported->profile);
        $frame = $restored->generate($imported->secret, 90);

        self::assertSame(135, $frame->expiresAt);
        self::assertSame(7, strlen($frame->code->reveal()));
        self::assertSame(2, $totp->verify($registration->secret, $frame->code->reveal(), 90)?->matchedStep);
    }

    /**
     * Ensure both event positions and leading zeroes remain intact through the short HOTP calls.
     *
     * @return void
     */
    public function testHotpReturnsTheSuccessorOfTheActualMatch(): void
    {
        $hotp = $this->auth->hotp;
        $secret = $this->auth->secrets->fromBytes(self::SHA1_KEY);

        self::assertSame(0, $hotp->enroll('Example', 'demo')->initialCounter);
        self::assertSame('755224', $hotp->generate(secret: $secret, counter: 0)->reveal());
        $match = $hotp->verify(secret: $secret, code: '254676', expectedCounter: 3, lookAhead: 2);

        self::assertNotNull($match);
        self::assertSame(5, $match->matchedCounter);
        self::assertSame(6, $match->nextCounter);
        self::assertNull($hotp->verify($secret, '254676', 3));
    }

    /**
     * Verify both text formats with exact case and distinct issuer profiles.
     *
     * @return void
     */
    public function testTextModulesShareTheTimedContract(): void
    {
        $secret = $this->auth->secrets->fromBytes(self::SHA256_KEY);
        $mixed = $this->auth->mixed;
        $letters = $this->auth->letters;

        self::assertSame(0, $mixed->verify($secret, 'LCV56P3S', 0)?->matchedStep);
        self::assertSame(0, $letters->verify($secret, 'EEUIWYXA', 0)?->matchedStep);
        self::assertNull($letters->verify($secret, 'eeuiwyxa', 0));
        self::assertSame('LCV56P3S', $mixed->generate($secret, 0)->code->reveal());
        self::assertSame('EEUIWYXA', $letters->generate($secret, 0)->code->reveal());
    }

    /**
     * Preserve the distinction between confirming an original question and reviewing a Scan operation.
     *
     * @return void
     */
    public function testChallengeModulesUseExactOriginalInputs(): void
    {
        $ocra = $this->auth->ocra;
        $ocraSecret = $this->auth->secrets->fromBytes(self::SHA1_KEY);
        self::assertTrue($ocra->verify(secret: $ocraSecret, question: '00000000', response: '237653'));
        self::assertFalse($ocra->verify($ocraSecret, '0', '237653'));
        self::assertSame('demo', $ocra->enroll('Example', 'demo')->accountName);

        $scan = $this->auth->scan;
        $scanSecret = $this->auth->secrets->fromBytes(self::SHA256_KEY);
        $payload = 'IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160';

        self::assertSame('demo', $scan->enroll(serviceId: 'demo')->serviceId);
        self::assertTrue($scan->verify(
            secret: $scanSecret,
            originalPayload: $payload,
            expectedServiceId: 'demo',
            response: '92618646',
            unixSeconds: 159,
        ));
        self::assertFalse($scan->verify($scanSecret, $payload, 'demo', '92618646', 160));
        self::assertFalse($scan->verify($scanSecret, $payload, 'another', '92618646', 159));
    }

    /**
     * Confirm that import, QR rendering and recovery generation need no global configuration.
     *
     * @return void
     */
    public function testSupportingModulesAreAvailableFromTheSameEntryPoint(): void
    {
        $registration = $this->auth->totp->enroll('Example', 'demo');
        $parsed = $this->auth->totp->import($registration->uri->reveal());
        $scan = $this->auth->scan->forPayment(new ScanContext('demo', 40, 160), '45.12', 'USD', 'A-24');

        self::assertSame(32, strlen($parsed->secret->revealBytes()));
        self::assertStringStartsWith("\x89PNG\r\n\x1a\n", $this->auth->qr->renderPng($parsed->uri));
        self::assertStringStartsWith("\x89PNG\r\n\x1a\n", $this->auth->qr->renderPng($scan));
        self::assertCount(10, $this->auth->recovery->generate());
    }

    /**
     * Exercise the byte sizes expected for issuance and the less restrictive standard import path.
     *
     * A standard credential may use a valid key of a different size from a freshly issued one.
     * Importing it must preserve the original bytes, including the last byte.
     *
     * @return void
     */
    public function testEachModuleIssuesTheExpectedKeySizeAndPreservesStandardImports(): void
    {
        $sha512 = new TotpProfile(algorithm: HmacAlgorithm::Sha512, digits: 8, periodSeconds: 30);
        $cases = [
            [$this->auth->totp, 32],
            [$this->auth->forProfile(TotpProfile::compatible()), 20],
            [$this->auth->forProfile($sha512), 64],
            [$this->auth->hotp, 20],
            [$this->auth->mixed, 32],
            [$this->auth->letters, 32],
            [$this->auth->ocra, 20],
            [$this->auth->scan, 32],
        ];

        foreach ($cases as [$module, $expectedBytes]) {
            $secret = $module->generateSecret();

            self::assertSame($expectedBytes, strlen($secret->revealBytes()));
        }

        $uri = 'otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=8&period=30';
        $registration = $this->auth->forProfile($sha512)->import($uri);

        self::assertTrue(hash_equals(self::SHA1_KEY, $registration->secret->revealBytes()));
    }

    /**
     * Round-trip every module without translating the URI into a second set of application options.
     *
     * @return void
     */
    public function testModulesImportTheirOwnRegistrations(): void
    {
        $modules = [
            $this->auth->totp,
            $this->auth->forProfile(TotpProfile::compatible()),
            $this->auth->forProfile(new TotpProfile(HmacAlgorithm::Sha512, 7, 45)),
            $this->auth->forProfile(new HotpProfile(7)),
            $this->auth->forProfile(new MixedCodeProfile(6)),
            $this->auth->forProfile(new LetterCodeProfile(7)),
            $this->auth->ocra,
        ];

        foreach ($modules as $module) {
            $original = $module->enroll('Example', 'demo');
            $imported = $module->import($original->uri->reveal());

            self::assertSame($module->profile(), $original->profile);
            self::assertSame($module->profile(), $imported->profile);
            self::assertSame($original->initialCounter, $imported->initialCounter);
            self::assertTrue(hash_equals($original->uri->reveal(), $imported->uri->reveal()));
        }

        $scan = $this->auth->scan;
        $registration = $scan->enroll('demo');
        $restored = $scan->import($registration->uri->reveal());

        self::assertSame('demo', $restored->serviceId);
        self::assertSame($registration->profile, $restored->profile);
    }

    /**
     * Reject each incompatible registration before it can reach a verifier for the wrong protocol.
     *
     * @return void
     */
    public function testModuleImportRejectsOtherProfilesAndWrongKeyLengths(): void
    {
        $totp = $this->auth->totp;
        $compatible = $this->auth->forProfile(TotpProfile::compatible());
        $hotp = $this->auth->hotp;
        $mixed = $this->auth->mixed;
        $letters = $this->auth->letters;
        $ocra = $this->auth->ocra;
        $scan = $this->auth->scan;
        $strict = $totp->enroll('Example', 'demo')->uri->reveal();
        $shortKey = 'otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=30';

        $cases = [
            [$totp, $shortKey],
            [$compatible, $strict],
            [$this->auth->forProfile(new TotpProfile(HmacAlgorithm::Sha256, 8, 45)), $strict],
            [$hotp, $this->auth->forProfile(new HotpProfile(8))->enroll('Example', 'demo')->uri->reveal()],
            [$mixed, $this->auth->forProfile(new MixedCodeProfile(6))->enroll('Example', 'demo')->uri->reveal()],
            [$letters, $this->auth->forProfile(new LetterCodeProfile(6))->enroll('Example', 'demo')->uri->reveal()],
            [$letters, $mixed->enroll('Example', 'demo')->uri->reveal()],
            [$mixed, $letters->enroll('Example', 'demo')->uri->reveal()],
            [$ocra, $scan->enroll('demo')->uri->reveal()],
            [$scan, $ocra->enroll('Example', 'demo')->uri->reveal()],
        ];

        foreach ($cases as $index => [$module, $uri]) {
            try {
                $module->import($uri);
                self::fail('An incompatible registration passed case ' . $index);
            } catch (InvalidEnrollmentException $exception) {
                self::assertStringNotContainsString($uri, $exception->getMessage());
            }
        }
    }
}
