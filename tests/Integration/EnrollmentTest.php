<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Integration;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Configuration;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Test enrollment through the same entry points used by the issuing service.
 *
 * The parser must preserve every key byte, label, profile parameter and initial counter when an issued
 * registration is read back.
 */
final class EnrollmentTest extends TestCase
{
    private const string KEY = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    /**
     * Open PHP-issued encrypted setup with Sodium, independently of the renderer.
     *
     * @return void
     */
    public function testEncryptedEnrollmentKeepsTheUnlockKeySeparate(): void
    {
        $authenticator = new Authenticator();
        $registration = $authenticator->totp->enroll('Demo', 'alice', searchDomain: 'BÜCHER.TEST');

        $packet = $authenticator->enrollment->encrypt($registration, unixSeconds: 1000);
        $second = $authenticator->enrollment->encrypt($registration, unixSeconds: 1000);
        $qr = $packet->qr->reveal();
        $header = 'IEXSETUP1:1000:';

        self::assertSame('xn--bcher-kva.test', $registration->searchDomain);
        self::assertSame(1300, $packet->expiresAt);
        self::assertFalse(hash_equals($packet->unlockKey(), $second->unlockKey()));
        self::assertTrue(str_starts_with($qr, $header));
        self::assertFalse(str_contains($qr, $packet->unlockKey()));
        self::assertFalse(str_contains($qr, $registration->secret->revealBase32()));
        self::assertFalse(str_contains(print_r($packet, true), $packet->unlockKey()));
        self::assertFalse(str_contains(var_export($packet, true), $packet->unlockKey()));
        self::assertSame('"[REDACTED]"', json_encode($packet));

        $key = sodium_base642bin($packet->unlockKey(), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $data = sodium_base642bin(substr($qr, strlen($header)), SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $nonceBytes = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $uri = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($data, $nonceBytes),
            $header,
            substr($data, 0, $nonceBytes),
            $key,
        );

        self::assertIsString($uri);
        self::assertTrue(hash_equals($registration->uri->reveal(), $uri));
        self::assertTrue(str_starts_with($authenticator->qr->renderPng($packet->qr), "\x89PNG"));

        $this->expectException(InvalidEnrollmentException::class);
        $authenticator->enrollment->encrypt($registration, PHP_INT_MAX);
    }

    /**
     * Check the time range before requesting any encryption material.
     *
     * An exclusive deadline can equal the maximum signed integer, while a
     * zero issue time cannot produce a valid mobile setup header.
     *
     * @return void
     */
    public function testEnvelopeTimeMustFitTheCompleteLifetime(): void
    {
        $sdk = new Authenticator();
        $pending = $sdk->totp->enroll('Example', 'time-boundary');
        $envelope = $sdk->enrollment->encrypt($pending, PHP_INT_MAX - 300);

        self::assertSame(PHP_INT_MAX, $envelope->expiresAt);

        $this->expectException(InvalidEnrollmentException::class);
        $sdk->enrollment->encrypt($pending, 0);
    }

    /**
     * A valid setup URI may be larger than a mobile QR after sealing.
     *
     * Combining the maximum key and account label forces expansion beyond
     * the renderer budget even though the input fits the import budget.
     *
     * @return void
     */
    public function testEncryptionRespectsTheFinalQrBudget(): void
    {
        $sdk = new Authenticator();
        $key = $sdk->secrets->fromBytes(str_repeat("\x42", 1024));
        $uri = 'otpauth://totp/' . str_repeat('x', 192) . '?secret=' . $key->revealBase32();
        $pending = $sdk->enrollment->parse($uri);

        $this->expectException(InvalidEnrollmentException::class);
        $sdk->enrollment->encrypt($pending, 1000);
    }

    /**
     * Import an existing counter as an exact integer independent of the configured width.
     *
     * The stored counter is part of the registration, so a nonzero value must
     * survive both normalized encoding and a second profile-specific import.
     *
     * @return void
     */
    public function testCanonicalCounterAndProfileRemainIndependent(): void
    {
        $sdk = new Authenticator(new Configuration(hotpDigits: 7));
        $prefix = 'otpauth://hotp/alice?secret=' . self::KEY;
        $input = $prefix . '&counter=0009223372036854775806&digits=%37';
        $registration = $sdk->hotp->import($input);
        $canonical = $registration->uri->reveal();

        self::assertSame(PHP_INT_MAX - 1, $registration->initialCounter);
        self::assertSame($prefix . '&algorithm=SHA1&digits=7&counter=9223372036854775806', $canonical);
        self::assertSame($registration->profile, $sdk->hotp->import($canonical)->profile);

        $this->expectException(InvalidEnrollmentException::class);
        (new Authenticator())->hotp->import($canonical);
    }

    /**
     * Optional search metadata must survive issuance without changing profile or counter semantics.
     *
     * @return void
     */
    public function testSearchDomainIsOnlyAnOptionalEnrollmentHint(): void
    {
        $authenticator = new Authenticator();
        $parser = $authenticator->enrollment;
        $totp = $authenticator->totp;
        $plain = $totp->enroll('Example', 'demo');
        self::assertNull($plain->searchDomain);
        self::assertStringNotContainsString('iex_domain', $plain->uri->reveal());

        $registrations = [
            $totp->enroll('Example', 'demo', searchDomain: 'Login.Example.TEST'),
            $authenticator->hotp->enroll('Example', 'demo', 19, searchDomain: 'login.example.test'),
            $authenticator->mixed->enroll('Example', 'demo', searchDomain: 'login.example.test'),
            $authenticator->letters->enroll('Example', 'demo', searchDomain: 'login.example.test'),
            $authenticator->ocra->enroll('Example', 'demo', searchDomain: 'login.example.test'),
            $authenticator->scan->enroll('demo', searchDomain: 'login.example.test'),
        ];

        foreach ($registrations as $registration) {
            $uri = $registration->uri->reveal();
            self::assertTrue(str_ends_with($uri, '&iex_domain=login.example.test'));
            $restored = $parser->parse($uri);
            self::assertSame('login.example.test', $restored->searchDomain);
            self::assertSame($registration->initialCounter, $restored->initialCounter);
            self::assertSame($registration->serviceId, $restored->serviceId);
            self::assertTrue(hash_equals($uri, $restored->uri->reveal()));
            self::assertStringNotContainsString('login.example.test', print_r($restored, true));
        }

        $base = 'otpauth://hotp/demo?secret=' . self::KEY . '&counter=0';
        $hotp = $authenticator->hotp;
        $record = $hotp->import($base . '&iex_domain=Login%2EExample.test');
        self::assertSame('login.example.test', $record->searchDomain);
        self::assertSame('755224', $hotp->generate($record->secret, 0)->reveal());
        self::assertNull($hotp->import($base)->searchDomain);
        $this->expectException(InvalidEnrollmentException::class);
        $parser->parseBatch([$base, $base . '&iex_domain=other.test']);
    }

    /**
     * Exercise both the service API and a QR from another issuer with the same invalid input.
     *
     * @return void
     */
    public function testInvalidSearchDomainsAreRejectedBeforeStorage(): void
    {
        $authenticator = new Authenticator();
        $base = 'otpauth://totp/demo?secret=' . self::KEY;
        $parser = $authenticator->enrollment;

        $invalidDomains = [
            '',
            'https://a.test',
            'a.test/x',
            'a.test:443',
            '127.0.0.1',
            'a..test',
            'u@a.test',
            'a.test.',
            '-a.test',
            'a-.test',
            'a.test?token',
            'a.123',
            'a%2Etest',
            str_repeat('x', 64) . '.test',
        ];

        foreach ($invalidDomains as $invalid) {
            try {
                $authenticator->totp->enroll('Demo', 'user', searchDomain: $invalid);
                self::fail('Invalid site accepted during issuance.');
            } catch (InvalidEnrollmentException $error) {
                self::assertStringNotContainsString(self::KEY, $error->getMessage());
            }

            try {
                $parser->parse($base . '&iex_domain=' . rawurlencode($invalid));
                self::fail('Invalid site accepted during import.');
            } catch (InvalidEnrollmentException $error) {
                self::assertStringNotContainsString(self::KEY, $error->getMessage());
            }
        }

        $this->expectException(InvalidEnrollmentException::class);
        $parser->parse($base . '&iex_domain=one.test&iex_domain=two.test');
    }

    /**
     * Confirm that equivalent UTF-8 spellings share a single canonical account identity.
     *
     * The path contains a combining accent while the query uses precomposed NFC. Repeating
     * the canonical link in the same batch must still trigger duplicate detection.
     *
     * @return void
     */
    public function testEquivalentIssuerSpellingsSurviveImportButCannotDuplicateABatchEntry(): void
    {
        $authenticator = new Authenticator();
        $parser = $authenticator->enrollment;
        $compatible = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
        $module = $compatible->totp;
        $base = 'otpauth://totp/Cafe%CC%81:demo?secret=' . self::KEY;
        $original = $base . '&issuer=Caf%C3%A9';
        $imported = $module->import($original);
        $canonical = $imported->uri->reveal();

        self::assertSame('Café', $imported->issuer);
        self::assertSame('demo', $imported->accountName);
        self::assertTrue(hash_equals($canonical, $module->import($base)->uri->reveal()));
        self::assertTrue(hash_equals($canonical, $module->import($canonical)->uri->reveal()));

        $this->expectException(InvalidEnrollmentException::class);
        $parser->parseBatch([$original, $canonical]);
    }

    /**
     * Exercise the maximum wire size including an optional issuer field and encoded spaces.
     *
     * Surrounding spaces are removed when canonicalizing the account. The raw URI limit
     * must apply before that normalization, including in the single-module import path.
     *
     * @return void
     */
    public function testExactUriLengthIsAcceptedAndTheNextByteIsRejected(): void
    {
        $compatible = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
        $module = $compatible->totp;
        $start = 'otpauth://totp/Example:demo?secret=' . self::KEY . '&issuer=Example';
        $remaining = 8192 - strlen($start);
        $padding = str_repeat('%20', intdiv($remaining, 3)) . str_repeat(' ', $remaining % 3);
        $link = $start . $padding;

        self::assertSame(8192, strlen($link));
        self::assertSame('Example', $module->import($link)->issuer);

        $this->expectException(InvalidEnrollmentException::class);
        $module->import($link . ' ');
    }

    /**
     * Treat text profile widths as literal single digits, while standard OTP fields allow
     * percent decoding. A valid six-character width must not be interpreted as the default.
     *
     * @return void
     */
    public function testTextWidthUsesTheLiteralWireFormat(): void
    {
        $link = 'iexauth://letters-v1/demo?secret=' . str_repeat('A', 52) . '&digits=';
        $authenticator = new Authenticator(new Configuration(letterLength: 6));
        $module = $authenticator->letters;

        self::assertSame($module->profile(), $module->import($link . '6')->profile);

        $this->expectException(InvalidEnrollmentException::class);
        $module->import($link . '%36');
    }

    /**
     * Keep equally sized iEX text profiles distinct when restoring a link.
     *
     * Both profiles share the same width and binary key policy. The protocol
     * authority must therefore be checked in addition to the query options.
     *
     * @return void
     */
    public function testMatchingTextWidthCannotSubstituteForProtocolIdentity(): void
    {
        $sdk = new Authenticator();
        $registration = $sdk->mixed->enroll('Example', 'demo');
        $uri = $registration->uri->reveal();

        self::assertSame($registration->profile, $sdk->mixed->import($uri)->profile);

        $this->expectException(InvalidEnrollmentException::class);
        $sdk->letters->import($uri);
    }

    /**
     * Issue each supported registration and verify its canonical URI after import.
     *
     * Each expected key length belongs to its registration. Checking the counter and service ID on
     * every result also verifies that unrelated fields remain absent.
     *
     * @return void
     */
    public function testEveryProfileRoundTrips(): void
    {
        $authenticator = new Authenticator();
        $compatible = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
        $custom = new Authenticator(new Configuration(
            totp: new TotpProfile(HmacAlgorithm::Sha512, 7, 45),
            hotpDigits: 7,
            mixedLength: 6,
            letterLength: 7,
        ));

        $registrations = [
            'iEX TOTP' => [$authenticator->totp->enroll('Example', 'demo'), 32],
            'compatible TOTP' => [$compatible->totp->enroll('Example', 'demo'), 20],
            'custom TOTP' => [$custom->totp->enroll('Example', 'demo'), 64],
            'HOTP' => [$custom->hotp->enroll('Example', 'demo', 12), 20],
            'mixed' => [$custom->mixed->enroll('Example', 'demo'), 32],
            'letters' => [$custom->letters->enroll('Example', 'demo'), 32],
            'OCRA' => [$authenticator->ocra->enroll('Example', 'demo'), 20],
            'Scan' => [$authenticator->scan->enroll('service.example'), 32],
        ];
        $parser = $authenticator->enrollment;

        foreach ($registrations as $name => [$original, $expectedKeyLength]) {
            $uri = $original->uri->reveal();
            $parsed = $parser->parse($uri);

            self::assertSame($expectedKeyLength, strlen($parsed->secret->revealBytes()), $name);
            self::assertTrue(hash_equals($original->secret->revealBytes(), $parsed->secret->revealBytes()), $name);
            self::assertTrue(hash_equals($uri, $parsed->uri->reveal()), $name);
            self::assertSame($original->issuer, $parsed->issuer, $name);
            self::assertSame($original->accountName, $parsed->accountName, $name);
            self::assertSame($original->initialCounter, $parsed->initialCounter, $name);
            self::assertSame($original->serviceId, $parsed->serviceId, $name);
        }
    }

    /**
     * Use the same wire data for ordinary and strict import and compare the resulting key policies.
     *
     * The algorithm, period and width are encoded in the URI. Only the calling service can decide
     * whether to require the stricter iEX key length for this credential.
     *
     * @return void
     */
    public function testStrictImportSelectsTheIexKeyPolicy(): void
    {
        $authenticator = new Authenticator();
        $enrollment = $authenticator->totp->enroll('Example', 'demo');
        $uri = $enrollment->uri->reveal();
        $parser = $authenticator->enrollment;

        $ordinary = $parser->parse($uri);
        $strict = $authenticator->totp->import($uri);

        self::assertInstanceOf(TotpProfile::class, $ordinary->profile);
        self::assertTrue($ordinary->profile->matchesIexParameters());
        self::assertFalse($ordinary->profile->requiresIexKey);
        self::assertEquals($enrollment->profile, $strict->profile);
        self::assertTrue(hash_equals($strict->uri->reveal(), $ordinary->uri->reveal()));
    }

    /**
     * Keep the six-digit compatibility preset separate from the iEX registration flow.
     *
     * @return void
     */
    public function testStrictImportRejectsCompatibleTotp(): void
    {
        $authenticator = new Authenticator();
        $compatible = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
        $enrollment = $compatible->totp->enroll('Example', 'demo');

        $this->expectException(InvalidEnrollmentException::class);
        $authenticator->totp->import($enrollment->uri->reveal());
    }

    /**
     * Check that canonically equivalent labels compare equally while literal plus signs survive.
     *
     * The encoded percent sign is intentional. Decoding it twice would change the account name.
     *
     * @return void
     */
    public function testLabelNormalizationAndEscaping(): void
    {
        $authenticator = new Authenticator(new Configuration(totp: TotpProfile::compatible()));
        $totp = $authenticator->totp;
        $first = $totp->enroll(" Cafe\u{0301} ", 'a+b/@test %20');
        $second = $totp->enroll('Café', 'a+b/@test %20');
        self::assertFalse(hash_equals($first->secret->revealBytes(), $second->secret->revealBytes()));
        self::assertTrue(str_contains($first->uri->reveal(), 'Caf%C3%A9:a%2Bb%2F%40test%20%2520?'));
        $raw = 'otpauth://totp/Cafe%CC%81%3Aa+b%2F%40test%20%2520?secret=' . self::KEY . '&issuer=Caf%C3%A9';

        $parsed = $authenticator->enrollment->parse($raw);
        self::assertSame('Café', $parsed->issuer);
        self::assertSame('a+b/@test %20', $parsed->accountName);
        self::assertTrue(str_contains($parsed->uri->reveal(), 'algorithm=SHA1&digits=6&period=30'));
    }

    /**
     * Describe invalid raw labels, query fields, numeric limits and profile combinations.
     *
     * @return iterable<string, array{string}> A stable case name and one malformed synthetic URI.
     */
    public static function rejectedUris(): iterable
    {
        $base = 'otpauth://totp/Example:user?secret=' . self::KEY;

        $invalidSuffixes = [
            '&secret=A',
            '&issuer=other',
            '&digits=',
            '&period=0',
            '&period=30.0',
            '&counter=1',
            '#',
            '&x=y',
            '&digits=6&digits=7',
            '&algorithm=md5',
            '&period=4294967296',
            '&digits=9',
            '&issuer=%GG',
            '&digits',
        ];

        foreach ($invalidSuffixes as $suffix) {
            yield $suffix => [$base . $suffix];
        }

        $invalidLabels = [
            '',
            'user/name',
            'a::b',
            'a%00',
            '%20',
            '%FF',
            'a%E2%80%AE',
            'x%EF%B8%8F',
            'a%',
            str_repeat('x', 193),
            // Each U+0344 expands to two combining marks under NFC. The original
            // string fits exactly, while the normalized form exceeds 192 bytes.
            str_repeat("\u{0344}", 96),
        ];

        foreach ($invalidLabels as $index => $label) {
            yield 'label ' . $index => ['otpauth://totp/' . $label . '?secret=' . self::KEY];
        }

        $hotp = 'otpauth://hotp/demo?secret=' . self::KEY;
        yield 'missing counter' => [$hotp];
        yield 'counter overflow' => [$hotp . '&counter=9223372036854775808'];
        yield 'more digits than the platform limit' => [$hotp . '&counter=10000000000000000000'];
        yield 'counter exhausted' => [$hotp . '&counter=' . PHP_INT_MAX];
        yield 'hotp algorithm' => [$hotp . '&counter=0&algorithm=sha256'];
        yield 'invalid key' => ['otpauth://totp/demo?secret=AAAA'];
        yield 'unknown kind' => ['iexauth://unrecognized/demo?secret=' . self::KEY];
        yield 'wrong key length' => ['iexauth://mixed-v1/demo?secret=' . self::KEY];
        yield 'unexpected parameter' => ['iexauth://ocra-qn08/demo?secret=' . self::KEY . '&digits=6'];
        yield 'scan issuer' => ['iexauth://scan-v1/demo?issuer=Example&secret=' . str_repeat('A', 52)];
        yield 'no key' => ['otpauth://totp/demo?digits=8'];
        yield 'bad width syntax' => ['iexauth://mixed-v1/demo?secret=' . str_repeat('A', 52) . '&digits=07'];
        yield 'scan prefix' => ['iexauth://scan-v1/issuer:demo?secret=' . str_repeat('A', 52)];
        yield 'too large' => [str_repeat('x', 8193)];
    }

    /**
     * Ensure callers receive the same public import error for all malformed registration inputs.
     *
     * @param string $uri Complete synthetic registration containing the invalid component.
     *
     * @return void
     */
    #[DataProvider('rejectedUris')]
    public function testRejectsMalformedUri(string $uri): void
    {
        $this->expectException(InvalidEnrollmentException::class);
        (new Authenticator())->enrollment->parse($uri);
    }

    /**
     * Prevent a valid event-based link from being treated as a strict iEX time-based registration.
     *
     * @return void
     */
    public function testStrictImportRejectsOtherProtocols(): void
    {
        $authenticator = new Authenticator();
        $registration = $authenticator->hotp->enroll('Example', 'account', 0);

        $this->expectException(InvalidEnrollmentException::class);
        $authenticator->totp->import($registration->uri->reveal());
    }

    /**
     * Reject the whole batch when two spellings normalize to the same issuer and account pair.
     *
     * @return void
     */
    public function testBatchUsesNormalizedLabels(): void
    {
        $parser = (new Authenticator())->enrollment;
        $first = 'otpauth://totp/Caf%C3%A9?secret=' . self::KEY;
        $other = 'otpauth://hotp/demo?counter=0&secret=' . self::KEY;
        self::assertCount(2, $parser->parseBatch([$first, $other]));

        $this->expectException(InvalidEnrollmentException::class);
        $parser->parseBatch([$first, 'otpauth://totp/Cafe%CC%81?secret=' . self::KEY]);
    }
}
