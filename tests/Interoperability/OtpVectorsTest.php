<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Interoperability;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use PHPUnit\Framework\TestCase;

/**
 * Compare public SDK calls with independently generated Rust results.
 *
 * Each fixture row has a stable position. Use the row number in diagnostics so a mismatch can be
 * reproduced without printing credential material.
 */
final class OtpVectorsTest extends TestCase
{
    private const string REFERENCE_KEY = '12345678901234567890123456789012';

    /**
     * Exercise all 64 numeric vectors, including long keys, nonstandard periods and integer limits.
     *
     * Standalone HOTP calculation covers the maximum counter. Matching is checked only where a
     * representable next position exists.
     *
     * @return void
     */
    public function testNumericProfilesAgainstRust(): void
    {
        $lines = $this->fixture('otp.ndjson', 64);
        $sdk = new Authenticator();

        foreach ($lines as $index => $line) {
            $row = json_decode($line, true, flags: JSON_THROW_ON_ERROR);
            self::assertIsArray($row);
            self::assertIsString($row['secret_hex'] ?? null);
            self::assertIsString($row['code'] ?? null);
            self::assertIsString($row['algorithm'] ?? null);
            self::assertIsString($row['kind'] ?? null);
            self::assertIsInt($row['digits'] ?? null);
            $bytes = hex2bin($row['secret_hex']);
            self::assertIsString($bytes);
            $secret = $sdk->secrets->fromBytes($bytes);
            $case = 'otp.ndjson #' . ($index + 1);

            if ($row['kind'] === 'hotp') {
                $hotp = $sdk->forProfile(new HotpProfile($row['digits']));
                self::assertIsInt($row['counter'] ?? null);
                $counter = $row['counter'];
                $actual = $hotp->generate($secret, $counter);
                self::assertTrue(hash_equals($row['code'], $actual->reveal()), $case);

                if ($counter < PHP_INT_MAX) {
                    $match = $hotp->verify($secret, $row['code'], $counter);
                    self::assertNotNull($match, $case);
                    self::assertTrue($counter === $match->matchedCounter, $case);
                    self::assertSame($counter + 1, $match->nextCounter, $case);
                }

                continue;
            }

            self::assertSame('totp', $row['kind']);
            self::assertIsInt($row['period'] ?? null);
            self::assertIsInt($row['unix_seconds'] ?? null);
            $period = $row['period'];
            $now = $row['unix_seconds'];
            $profile = new TotpProfile(
                algorithm: HmacAlgorithm::from(strtolower($row['algorithm'])),
                digits: $row['digits'],
                periodSeconds: $period,
            );
            $totp = $sdk->forProfile($profile);

            $frame = $totp->generate($secret, $now);
            $match = $totp->verify($secret, $row['code'], $now);
            $start = $now - $now % $period;

            self::assertTrue(hash_equals($row['code'], $frame->code->reveal()), $case);
            self::assertSame(intdiv($now, $period), $frame->timeStep);
            self::assertSame($start, $frame->validFrom);
            self::assertSame($start + $period, $frame->expiresAt);
            self::assertSame($frame->timeStep, $match?->matchedStep);
            self::assertSame(0, $match->offsetSteps);
        }
    }

    /**
     * Check both text formats at every supported width and across interval boundaries.
     *
     * Each expected string is also submitted in lowercase and with its step already accepted.
     *
     * @return void
     */
    public function testTextProfilesAgainstRust(): void
    {
        $sdk = new Authenticator();
        $secret = $sdk->secrets->fromBytes(self::REFERENCE_KEY);

        foreach (['mixed-v1.tsv' => 33, 'letters-v1.tsv' => 15] as $name => $count) {
            foreach ($this->fixture($name, $count) as $index => $line) {
                [$length, $time, $code] = explode("\t", $line);
                $profile = $name === 'mixed-v1.tsv'
                    ? new MixedCodeProfile((int) $length)
                    : new LetterCodeProfile((int) $length);
                $module = $sdk->forProfile($profile);
                $now = (int) $time;
                $step = intdiv($now, 30);

                $frame = $module->generate($secret, $now);
                self::assertTrue(hash_equals($code, $frame->code->reveal()), $name . ' #' . ($index + 1));
                self::assertSame($step, $module->verify($secret, $code, $now)?->matchedStep);
                self::assertNull($module->verify($secret, $code, $now, $step));
                self::assertNull($module->verify($secret, strtolower($code), $now));
                self::assertSame(($step + 1) * 30, $frame->expiresAt);
            }
        }
    }

    /**
     * Verify the five operation types against the reference answers and both lifetime boundaries.
     *
     * Changing the service, nonce or response must invalidate the comparison.
     *
     * @return void
     */
    public function testScanAcceptsOnlyTheOriginalOperation(): void
    {
        $sdk = new Authenticator();
        $secret = $sdk->secrets->fromBytes(self::REFERENCE_KEY);
        $scan = $sdk->scan;
        $operations = $this->fixture('actions.tsv', 7);
        $operations[] = "IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160\t92618646";

        foreach ($operations as $line) {
            [$payload, $response] = explode("\t", $line);
            self::assertTrue($scan->verify($secret, $payload, 'demo', $response, 40));
            self::assertTrue($scan->verify($secret, $payload, 'demo', $response, 159));
            self::assertFalse($scan->verify($secret, $payload, 'demo', $response, 39));
            self::assertFalse($scan->verify($secret, $payload, 'demo', $response, 160));
            self::assertFalse($scan->verify($secret, $payload, 'other', $response, 40));
            self::assertFalse($scan->verify($secret, $payload, 'demo', $response . "\n", 40));
            $changed = str_replace('01234567', '11234567', $payload);
            self::assertFalse($scan->verify($secret, $changed, 'demo', $response, 40));
        }
    }

    /**
     * Compare numeric questions with the independent RFC 6287 answers, including eight leading zeros.
     *
     * @return void
     */
    public function testOcraQuestions(): void
    {
        $sdk = new Authenticator();
        $secret = $sdk->secrets->fromBytes('12345678901234567890');
        $ocra = $sdk->ocra;

        $answers = [
            '237653',
            '243178',
            '653583',
            '740991',
            '608993',
            '388898',
            '816933',
            '224598',
            '750600',
            '294470',
        ];

        foreach ($answers as $digit => $answer) {
            $question = str_repeat((string) $digit, 8);
            self::assertTrue($ocra->verify($secret, $question, $answer));
        }

        self::assertFalse($ocra->verify($secret, '11111111', '237653'));
        self::assertFalse($ocra->verify($secret, '11111111', '243178 '));
    }

    /**
     * Read a pinned set of public vectors and check that no rows disappeared during distribution.
     *
     * @param string $name File name under the package's fixtures directory.
     * @param int $count Expected number of nonempty records.
     *
     * @return list<string> Records in their published order with line endings removed.
     */
    private function fixture(string $name, int $count): array
    {
        $rows = file(__DIR__ . '/../Fixtures/' . $name, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        self::assertIsArray($rows);
        self::assertCount($count, $rows);

        return $rows;
    }
}
