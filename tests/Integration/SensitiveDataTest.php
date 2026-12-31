<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Integration;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Exception\InvalidRecoveryCodeCountException;
use LogicException;
use PHPUnit\Framework\TestCase;

/**
 * Check how credential-bearing results behave when inspected by standard PHP diagnostics.
 *
 * Only synthetic registrations are used. Assertions avoid printing the underlying values when a check
 * fails.
 */
final class SensitiveDataTest extends TestCase
{
    /**
     * Inspect nested results through JSON, debugging, property export and serialization.
     *
     * The diagnostic form must be independent of the submitted code, shared key or operation payload.
     *
     * @return void
     */
    public function testSensitiveObjectsHideValuesAndRejectSerialization(): void
    {
        $authenticator = new Authenticator();
        $totp = $authenticator->totp;
        $enrollment = $totp->enroll('Example', 'demo@example.test');
        $frame = $totp->generate($enrollment->secret, 0);
        $recovery = $authenticator->recovery->generate(1)[0];
        $context = new ScanContext('demo', 0, 1);
        $operation = $authenticator->scan->forPayment($context, '1.50', 'USD', 'demo-user');
        $objects = [
            $enrollment,
            $enrollment->secret,
            $enrollment->uri,
            $frame,
            $frame->code,
            $recovery,
            $operation,
        ];

        foreach ($objects as $object) {
            self::assertSame('"[REDACTED]"', json_encode($object, JSON_THROW_ON_ERROR));
            self::assertStringContainsString('[REDACTED]', print_r($object, true));

            try {
                serialize($object);
                self::fail('Unexpected export of a sensitive object.');
            } catch (LogicException $exception) {
                self::assertNull($exception->getPrevious());
            }
        }

        $debug = var_export($objects, true);
        self::assertFalse(str_contains($debug, $enrollment->secret->revealBase32()));
        self::assertFalse(str_contains($debug, $recovery->reveal()));
        self::assertFalse(str_contains($debug, $operation->revealPayload()));
    }

    /**
     * A reconstruction attempt must fail before it can replace any bytes of an issued credential.
     *
     * @return void
     */
    public function testSensitiveValuesRejectReconstruction(): void
    {
        $secret = (new Authenticator())->totp->generateSecret();

        $this->expectException(LogicException::class);
        $secret->__unserialize([]);
    }

    /**
     * Exercise an invalid import while exception arguments are enabled.
     *
     * Restore the original runtime setting even when an assertion fails, so later tests use the
     * caller's configuration.
     *
     * @return void
     */
    public function testErrorTraceRedactsUri(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        self::assertIsString($previous);
        $marker = 'synthetic-sensitive-marker';

        try {
            (new Authenticator())->enrollment->parse('otpauth://totp/user?secret=' . $marker);
            self::fail('Unexpected acceptance of an invalid secret.');
        } catch (InvalidEnrollmentException $exception) {
            self::assertNull($exception->getPrevious());
            self::assertFalse(str_contains(print_r($exception->getTrace(), true), $marker));
            self::assertFalse(str_contains($exception->getMessage(), $marker));
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }

    /**
     * Keep a whole import batch hidden when a later record fails validation.
     *
     * Unlike a malformed single key, this failure originates from a mismatch
     * between two issuer fields after successful URI decoding.
     *
     * @return void
     */
    public function testBatchErrorDoesNotExportOtherRegistrations(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        self::assertIsString($previous);
        $key = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
        $links = [
            'otpauth://totp/alice?secret=' . $key,
            'otpauth://totp/demo:bob?secret=' . $key . '&issuer=unrelated',
        ];

        try {
            (new Authenticator())->enrollment->parseBatch($links);
            self::fail('Conflicting issuer accepted.');
        } catch (InvalidEnrollmentException $exception) {
            self::assertNull($exception->getPrevious());
            self::assertFalse(str_contains(print_r($exception->getTrace(), true), $key));
            self::assertFalse(str_contains($exception->getMessage(), $key));
        } finally {
            ini_set('zend.exception_ignore_args', $previous);
        }
    }

    /**
     * Verify the size and canonical alphabet of a fresh batch and reject an empty issuance request.
     *
     * @return void
     */
    public function testRecoveryBatch(): void
    {
        $generator = (new Authenticator())->recovery;
        $codes = $generator->generate();
        self::assertCount(10, $codes);
        $seen = [];

        foreach ($codes as $code) {
            $text = $code->reveal();
            self::assertTrue(preg_match('/\A[A-Z2-7]{26}\z/', $text) === 1);
            self::assertFalse(isset($seen[$text]));
            $seen[$text] = true;
        }

        $this->expectException(InvalidRecoveryCodeCountException::class);
        $generator->generate(0);
    }
}
