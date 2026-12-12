<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Unit;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\CounterExhaustedException;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidProfileException;
use IEXExchanger\Authenticator\Exception\InvalidRecoveryCodeCountException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use IEXExchanger\Authenticator\Exception\InvalidTimeException;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Verification\TimeStepWindow;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Exercise input limits through ordinary caller entry points.
 *
 * The cases distinguish a rejected configuration from a well-formed credential that simply failed to
 * match.
 */
final class BoundaryTest extends TestCase
{
    /**
     * Check every supported output width through both account enrollment and re-import.
     *
     * The versioned text formats include the width in their protocol input. A label or URI
     * round trip must never silently replace a six- or seven-character profile with eight.
     *
     * @param int $width The exact number of symbols selected by the issuer.
     *
     * @return void
     */
    #[TestWith([6])]
    #[TestWith([7])]
    #[TestWith([8])]
    public function testAllOutputWidthsSurviveRegistrationAndImport(int $width): void
    {
        $settings = new TotpProfile(algorithm: HmacAlgorithm::Sha256, digits: $width, periodSeconds: 30);
        $modules = [
            Authenticator::totp($settings),
            Authenticator::hotp(digits: $width),
            Authenticator::mixedCodes(length: $width),
            Authenticator::letterCodes(length: $width),
        ];

        foreach ($modules as $module) {
            $registration = $module->enroll(issuer: 'Example', accountName: 'device');
            $link = $registration->uri->reveal();
            $restored = $module->import($link);

            self::assertTrue(str_contains($link, '&digits=' . $width));
            self::assertEquals($module->profile(), $restored->profile);
            self::assertTrue(hash_equals($link, $restored->uri->reveal()));
        }
    }

    /**
     * Reject incompatible settings at construction time, before issuing a credential.
     *
     * Each case changes one setting while keeping the other within its supported range.
     *
     * @param int $digits Requested number of decimal digits.
     * @param int $periodSeconds Duration supplied to the issuer's TOTP factory.
     *
     * @return void
     */
    #[TestWith([5, 30], 'below minimum width')]
    #[TestWith([9, 30], 'above maximum width')]
    #[TestWith([8, 0], 'zero period')]
    #[TestWith([7, 4_294_967_296], 'period exceeds the device limit')]
    public function testInvalidTotpSettings(int $digits, int $periodSeconds): void
    {
        $factory = (new Authenticator())->totp();

        $this->expectException(InvalidProfileException::class);
        $factory->custom(HmacAlgorithm::Sha256, $digits, $periodSeconds);
    }

    /**
     * Ensure the iEX flag cannot be combined with a different digest, width or period.
     *
     * These settings work individually in a custom profile. Each contradicts the strict preset.
     *
     * @param HmacAlgorithm $algorithm Digest selected for the registration.
     * @param int $digits Width of the numeric code.
     * @param int $periodSeconds Length of each time interval.
     *
     * @return void
     */
    #[TestWith([HmacAlgorithm::Sha1, 8, 30], 'different digest')]
    #[TestWith([HmacAlgorithm::Sha256, 6, 30], 'different width')]
    #[TestWith([HmacAlgorithm::Sha256, 8, 60], 'different period')]
    public function testContradictoryIexSettings(HmacAlgorithm $algorithm, int $digits, int $periodSeconds): void
    {
        $this->expectException(InvalidProfileException::class);

        new TotpProfile($algorithm, $digits, $periodSeconds, requiresIexKey: true);
    }

    /**
     * Reject a nine-digit HOTP configuration before any counter is supplied.
     *
     * @return void
     */
    public function testHotpWidthAboveMaximum(): void
    {
        $this->expectException(InvalidProfileException::class);
        (new Authenticator())->hotp(digits: 9);
    }

    /**
     * Reject a mixed credential whose requested length is below the protocol minimum.
     *
     * @return void
     */
    public function testMixedCodeBelowMinimumLength(): void
    {
        $this->expectException(InvalidProfileException::class);
        (new Authenticator())->mixedCodes(length: 5);
    }

    /**
     * Reject a letters-only credential too long for the versioned device format.
     *
     * @return void
     */
    public function testLetterCodeAboveMaximumLength(): void
    {
        $this->expectException(InvalidProfileException::class);
        (new Authenticator())->letterCodes(length: 9);
    }

    /**
     * Require a non-negative look-back distance even when future steps are disabled.
     *
     * @return void
     */
    public function testNegativeWindow(): void
    {
        $this->expectException(InvalidProfileException::class);
        new TimeStepWindow(pastSteps: -1);
    }

    /**
     * Require null for absent history. A negative step must never stand in for a new credential.
     *
     * @return void
     */
    public function testNegativeLastAcceptedStep(): void
    {
        $totp = (new Authenticator())->totp()->iex();

        $this->expectException(InvalidTimeException::class);
        self::assertNull($totp->matchCode($totp->generateSecret(), '00000000', 0, -1));
    }

    /**
     * Refuse a new HOTP registration that could never advance after its first accepted code.
     *
     * @return void
     */
    public function testCannotEnrollExhaustedCounter(): void
    {
        $this->expectException(CounterExhaustedException::class);
        (new Authenticator())->hotp()->createEnrollment('Example', 'demo', PHP_INT_MAX);
    }

    /**
     * Verify that a standard URI can have iEX numeric parameters without meeting its key requirement.
     *
     * @return void
     */
    public function testTrustedImportChecksLengthIndependentlyFromProfile(): void
    {
        $parser = (new Authenticator())->enrollmentUris();
        $uri = 'otpauth://totp/example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8';
        self::assertSame('example', $parser->parse($uri)->accountName);

        $this->expectException(InvalidEnrollmentException::class);
        $parser->parseIexTotp($uri);
    }

    /**
     * Check that a valid OCRA key is rejected by a module requiring a 32-byte credential.
     *
     * @return void
     */
    public function testFixedProfileRejectsWrongKey(): void
    {
        $sdk = new Authenticator();
        $this->expectException(InvalidSecretException::class);
        $sdk->mixedCodes()->codeAt($sdk->ocra()->generateSecret(), 0);
    }

    /**
     * Accept 64 distinct registrations and reject the next entry before returning any partial result.
     *
     * @return void
     */
    public function testBatchCountLimit(): void
    {
        $sdk = new Authenticator();
        $totp = $sdk->totp()->iex();
        $uris = [];

        for ($index = 0; $index < 64; ++$index) {
            $uris[] = $totp->createEnrollment('Example', 'account-' . $index)->uri->reveal();
        }

        self::assertCount(64, $sdk->enrollmentUris()->parseBatch($uris));
        $uris[] = $totp->createEnrollment('Example', 'extra')->uri->reveal();
        $this->expectException(InvalidEnrollmentException::class);
        $sdk->enrollmentUris()->parseBatch($uris);
    }

    /**
     * Fill the aggregate budget with distinct, individually valid registrations.
     *
     * One extra byte must fail solely because of the batch budget. A list of malformed or
     * duplicate links would also fail when that particular check was accidentally removed.
     *
     * @return void
     */
    public function testBatchByteLimit(): void
    {
        $parser = Authenticator::enrollmentUris();
        $links = [];

        for ($index = 0; $index < 64; ++$index) {
            $prefix = 'otpauth://totp/demo-' . $index . '?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=';
            $period = str_pad('30', 4096 - strlen($prefix), '0', STR_PAD_LEFT);
            $links[] = $prefix . $period;
        }

        self::assertCount(64, $parser->parseBatch($links));
        $links[0] .= '0';
        self::assertSame('demo-0', $parser->parse($links[0])->accountName);

        $this->expectException(InvalidEnrollmentException::class);
        $parser->parseBatch($links);
    }

    /**
     * Confirm the largest supported recovery batch and reject the very next count before allocating
     * it.
     *
     * @return void
     */
    public function testRecoveryLimit(): void
    {
        $generator = (new Authenticator())->recoveryCodes();
        self::assertCount(100, $generator->generate(100));

        $this->expectException(InvalidRecoveryCodeCountException::class);
        $generator->generate(101);
    }
}
