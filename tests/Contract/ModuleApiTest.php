<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Otp\Totp;
use IEXExchanger\Authenticator\Otp\TotpFactory;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;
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

    /**
     * Check the default login path at the last second of an interval and immediately afterwards.
     *
     * @return void
     */
    public function testDefaultTotpIsReadyWithoutASecondSelector(): void
    {
        $totp = Authenticator::totp();
        $secret = Authenticator::secrets()->fromBytes(self::SHA256_KEY);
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
        $key = Authenticator::secrets()->fromBytes(self::SHA1_KEY);
        $compatible = Authenticator::totp(profile: TotpProfile::compatible());
        $custom = Authenticator::totp(new TotpProfile(HmacAlgorithm::Sha256, 8, 30));

        self::assertSame(0, $compatible->verify($key, '755224', 0)?->matchedStep);
        self::assertSame(8, strlen($custom->generate($key, 0)->code->reveal()));
        self::assertSame(0, $compatible->verify($key, '755224', 0)->matchedStep);

        $this->expectException(InvalidSecretException::class);
        Authenticator::totp()->generate($key, 0);
    }

    /**
     * Inspect trusted settings before issuance, without generating a key or a setup link.
     *
     * A module must retain its original immutable configuration after another profile is
     * selected or a legacy selector is used on that same module.
     *
     * @return void
     */
    public function testProfilesAreInspectableWithoutIssuingACredential(): void
    {
        $profile = new TotpProfile(algorithm: HmacAlgorithm::Sha512, digits: 7, periodSeconds: 45);
        $module = Authenticator::totp($profile);
        $compatible = $module->compatible();

        self::assertSame($profile, $module->profile());
        self::assertEquals(TotpProfile::compatible(), $compatible->profile());
        self::assertEquals(TotpProfile::iex(), Authenticator::totp()->profile());
        self::assertSame(7, Authenticator::hotp(7)->profile()->digits);
        self::assertSame(8, Authenticator::mixedCodes()->profile()->length);
        self::assertSame(6, Authenticator::letterCodes(6)->profile()->length);
        self::assertSame(ChallengeProfile::OcraQn08, Authenticator::ocra()->profile());
        self::assertSame(ChallengeProfile::ScanV1, Authenticator::scan()->profile());
    }

    /**
     * Bind an imported registration to its original profile, including non-default periods.
     *
     * @return void
     */
    public function testEnrollmentAndImportPreserveTheSelectedProfile(): void
    {
        $profile = new TotpProfile(algorithm: HmacAlgorithm::Sha512, digits: 7, periodSeconds: 45);
        $totp = Authenticator::totp($profile);
        $registration = $totp->enroll(issuer: 'Example', accountName: 'team@example.test');
        $imported = Authenticator::enrollmentUris()->parse($registration->uri->reveal());

        self::assertInstanceOf(TotpProfile::class, $imported->profile);
        self::assertEquals($profile, $imported->profile);
        $restored = Authenticator::totp($imported->profile);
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
        $hotp = Authenticator::hotp();
        $secret = Authenticator::secrets()->fromBytes(self::SHA1_KEY);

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
        $secret = Authenticator::secrets()->fromBytes(self::SHA256_KEY);
        $mixed = Authenticator::mixedCodes();
        $letters = Authenticator::letterCodes();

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
        $ocra = Authenticator::ocra();
        $ocraSecret = Authenticator::secrets()->fromBytes(self::SHA1_KEY);
        self::assertTrue($ocra->verify(secret: $ocraSecret, question: '00000000', response: '237653'));
        self::assertFalse($ocra->verify($ocraSecret, '0', '237653'));
        self::assertSame('demo', $ocra->enroll('Example', 'demo')->accountName);

        $scan = Authenticator::scan();
        $scanSecret = Authenticator::secrets()->fromBytes(self::SHA256_KEY);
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
        $registration = Authenticator::totp()->enroll('Example', 'demo');
        $parsed = Authenticator::enrollmentUris()->parseIexTotp($registration->uri->reveal());
        $scan = Authenticator::scan()->forPayment(new ScanContext('demo', 40, 160), '45.12', 'USD', 'A-24');

        self::assertSame(32, strlen($parsed->secret->revealBytes()));
        self::assertStringStartsWith("\x89PNG\r\n\x1a\n", Authenticator::qr()->renderPng($parsed->uri));
        self::assertStringStartsWith("\x89PNG\r\n\x1a\n", Authenticator::qr()->renderPng($scan));
        self::assertCount(10, Authenticator::recoveryCodes()->generate());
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
            [Authenticator::totp(), 32],
            [Authenticator::totp(TotpProfile::compatible()), 20],
            [Authenticator::totp($sha512), 64],
            [Authenticator::hotp(), 20],
            [Authenticator::mixedCodes(), 32],
            [Authenticator::letterCodes(), 32],
            [Authenticator::ocra(), 20],
            [Authenticator::scan(), 32],
        ];

        foreach ($cases as [$module, $expectedBytes]) {
            $secret = $module->generateSecret();

            self::assertSame($expectedBytes, strlen($secret->revealBytes()));
        }

        $uri = 'otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=8&period=30';
        $registration = Authenticator::totp($sha512)->import($uri);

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
            Authenticator::totp(),
            Authenticator::totp(TotpProfile::compatible()),
            Authenticator::totp(new TotpProfile(HmacAlgorithm::Sha512, 7, 45)),
            Authenticator::hotp(7),
            Authenticator::mixedCodes(6),
            Authenticator::letterCodes(7),
            Authenticator::ocra(),
        ];

        foreach ($modules as $module) {
            $original = $module->enroll('Example', 'demo');
            $imported = $module->import($original->uri->reveal());

            self::assertSame($module->profile(), $original->profile);
            self::assertSame($module->profile(), $imported->profile);
            self::assertSame($original->initialCounter, $imported->initialCounter);
            self::assertTrue(hash_equals($original->uri->reveal(), $imported->uri->reveal()));
        }

        $scan = Authenticator::scan();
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
        $totp = Authenticator::totp();
        $compatible = Authenticator::totp(TotpProfile::compatible());
        $hotp = Authenticator::hotp();
        $mixed = Authenticator::mixedCodes();
        $letters = Authenticator::letterCodes();
        $ocra = Authenticator::ocra();
        $scan = Authenticator::scan();
        $strict = $totp->enroll('Example', 'demo')->uri->reveal();
        $shortKey = 'otpauth://totp/demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=30';

        $cases = [
            [$totp, $shortKey],
            [$compatible, $strict],
            [Authenticator::totp(new TotpProfile(HmacAlgorithm::Sha256, 8, 45)), $strict],
            [$hotp, Authenticator::hotp(8)->enroll('Example', 'demo')->uri->reveal()],
            [$mixed, Authenticator::mixedCodes(6)->enroll('Example', 'demo')->uri->reveal()],
            [$letters, Authenticator::letterCodes(6)->enroll('Example', 'demo')->uri->reveal()],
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

    /**
     * Preserve the original factory type, instance syntax and named arguments for deployed callers.
     *
     * @return void
     */
    public function testOriginalTOTPFactoryCanStillBePassedToAnExistingConsumer(): void
    {
        $sdk = new Authenticator();
        $totp = $this->legacyVerifier($sdk->totp());
        $secret = $sdk->secrets()->fromBytes(bytes: self::SHA256_KEY);
        $result = $totp->matchCode(secret: $secret, submittedCode: '46119246', unixSeconds: 59);

        self::assertSame(1, $result?->matchedStep);
        self::assertSame('46119246', $this->legacyVerifier(new TotpFactory())->codeAt($secret, 59)->code->reveal());
    }

    /**
     * Model a consumer whose public parameter type predates the direct module API.
     *
     * @param TotpFactory $factory Original selector passed by an integrating application.
     *
     * @return Totp The explicit strict module requested by the original consumer.
     */
    private function legacyVerifier(TotpFactory $factory): Totp
    {
        return $factory->iex();
    }
}
