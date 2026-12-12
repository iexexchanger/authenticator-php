<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Secret\SharedSecret;
use IEXExchanger\Authenticator\Verification\CounterBasedCodeVerifier;
use IEXExchanger\Authenticator\Verification\TimeBasedCodeVerifier;
use NoDiscard;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use SensitiveParameter;

/**
 * Protect named calls made by existing integrations, including code that depends on an interface.
 *
 * PHP permits a method implementation to rename a parameter. That change would invalidate named calls
 * even when type compatibility is preserved.
 */
final class NamedArgumentsTest extends TestCase
{
    /**
     * Require trace redaction for setup links, standalone key imports and generated values.
     *
     * Resolve the methods on the objects returned by the public API. This covers inherited
     * methods and trait methods exactly as a consumer would call them.
     *
     * @return void
     */
    public function testCredentialArgumentsAreSensitiveAcrossModuleBoundaries(): void
    {
        $modules = [
            Authenticator::totp(),
            Authenticator::hotp(),
            Authenticator::mixedCodes(),
            Authenticator::letterCodes(),
            Authenticator::ocra(),
            Authenticator::scan(),
        ];

        foreach ($modules as $module) {
            $this->checkSensitiveInput($module, 'import', 'uri');
        }

        $totp = Authenticator::totp();
        $secret = Authenticator::secrets()->fromBytes('12345678901234567890123456789012');
        $frame = $totp->generate($secret, 59);

        $this->checkSensitiveInput(Authenticator::secrets(), 'fromBytes', 'bytes');
        $this->checkSensitiveInput(Authenticator::secrets(), 'fromBase32', 'base32');
        $this->checkSensitiveInput(Authenticator::enrollmentUris(), 'parse', 'uri');
        $this->checkSensitiveInput(Authenticator::enrollmentUris(), 'parseBatch', 'uris');
        $this->checkSensitiveInput(Authenticator::qr(), 'renderPng', 'payload');
        $this->checkSensitiveInput($totp, 'generate', 'secret');
        $this->checkSensitiveInput($frame, '__construct', 'code');
    }

    /**
     * Inspect the concrete methods called by PHP and compare their parameter order with the public
     * contract.
     *
     * The implementation itself must mark sensitive inputs and warn when a verification result is
     * ignored. Attributes declared only on an interface do not provide those guarantees.
     *
     * @return void
     */
    public function testVerifierContracts(): void
    {
        $authenticator = new Authenticator();
        $timed = [$authenticator->totp()->iex(), $authenticator->mixedCodes(), $authenticator->letterCodes()];
        $arguments = ['secret', 'submittedCode', 'unixSeconds', 'lastAcceptedStep', 'window'];

        foreach ($timed as $module) {
            $this->checkMethod($module, 'matchCode', $arguments, ['secret', 'submittedCode']);
            self::assertSame(3, (new ReflectionMethod($module, 'matchCode'))->getNumberOfRequiredParameters());
        }

        $this->checkMethod(
            $authenticator->hotp(),
            'matchCode',
            ['secret', 'submittedCode', 'expectedCounter', 'lookAhead'],
            ['secret', 'submittedCode'],
        );
        $this->checkMethod(
            $authenticator->ocra(),
            'verifyResponse',
            ['secret', 'question', 'submittedResponse'],
            ['secret', 'question', 'submittedResponse'],
        );
        $this->checkMethod(
            $authenticator->scan(),
            'verifyResponse',
            ['secret', 'originalPayload', 'expectedServiceId', 'submittedResponse', 'unixSeconds'],
            ['secret', 'originalPayload', 'submittedResponse'],
        );
    }

    /**
     * Verify the public parameter names and attributes of the preferred module methods.
     *
     * Existing callers still invoke the original verification interfaces. Both surfaces
     * must protect the same arguments and signal when a decision would be discarded.
     *
     * @return void
     */
    public function testModuleVerificationArguments(): void
    {
        $timed = [
            Authenticator::totp(),
            Authenticator::mixedCodes(),
            Authenticator::letterCodes(),
        ];

        foreach ($timed as $module) {
            $this->checkMethod(
                $module,
                'verify',
                ['secret', 'code', 'unixSeconds', 'lastAcceptedStep', 'window'],
                ['secret', 'code'],
            );
        }

        $this->checkMethod(
            Authenticator::hotp(),
            'verify',
            ['secret', 'code', 'expectedCounter', 'lookAhead'],
            ['secret', 'code'],
        );
        $this->checkMethod(
            Authenticator::ocra(),
            'verify',
            ['secret', 'question', 'response'],
            ['secret', 'question', 'response'],
        );
        $this->checkMethod(
            Authenticator::scan(),
            'verify',
            ['secret', 'originalPayload', 'expectedServiceId', 'response', 'unixSeconds'],
            ['secret', 'originalPayload', 'response'],
        );
    }

    /**
     * Pass both implementations through their narrow interfaces using public argument names.
     *
     * The test uses a known code at epoch zero so an accidental truthiness check cannot hide a valid
     * match.
     *
     * @return void
     */
    public function testCallThroughInterfaces(): void
    {
        $authenticator = new Authenticator();
        $key = $authenticator->secrets()->fromBytes(bytes: '12345678901234567890');

        $this->verifyThroughContracts(
            timed: $authenticator->totp()->compatible(),
            counter: $authenticator->hotp(digits: 6),
            secret: $key,
        );
    }

    /**
     * Check that both interfaces distinguish a successful match at position zero from rejection.
     *
     * @param TimeBasedCodeVerifier $timed A six-digit SHA-1 time-based profile.
     * @param CounterBasedCodeVerifier $counter A six-digit RFC 4226 verifier.
     * @param SharedSecret $secret Public key shared by these two test vectors.
     *
     * @return void
     */
    private function verifyThroughContracts(
        TimeBasedCodeVerifier $timed,
        CounterBasedCodeVerifier $counter,
        #[SensitiveParameter] SharedSecret $secret,
    ): void {
        $timeMatch = $timed->matchCode(
            secret: $secret,
            submittedCode: '755224',
            unixSeconds: 0,
            lastAcceptedStep: null,
            window: null,
        );
        $counterMatch = $counter->matchCode(
            secret: $secret,
            submittedCode: '755224',
            expectedCounter: 0,
            lookAhead: 0,
        );

        self::assertSame(0, $timeMatch?->matchedStep);
        self::assertSame(0, $counterMatch?->matchedCounter);
    }

    /**
     * Assert the attribute on the exact parameter, including promoted object properties.
     *
     * @param object $target Module or result whose concrete declaration is being tested.
     * @param string $methodName Public method or constructor name.
     * @param string $parameterName Argument carrying confidential input.
     *
     * @return void
     */
    private function checkSensitiveInput(object $target, string $methodName, string $parameterName): void
    {
        $parameter = new \ReflectionParameter([$target, $methodName], $parameterName);

        self::assertCount(
            1,
            $parameter->getAttributes(SensitiveParameter::class),
            $target::class . '::' . $methodName . '($' . $parameterName . ')',
        );
    }

    /**
     * Compare the declaration with the names and attributes used by the caller.
     *
     * @param object $module Concrete verifier returned through the public entry point.
     * @param string $name Verification method to inspect.
     * @param list<string> $names Parameter names in declaration order.
     * @param list<string> $sensitive Arguments that must be redacted in stack traces.
     *
     * @return void
     */
    private function checkMethod(object $module, string $name, array $names, array $sensitive): void
    {
        $method = new ReflectionMethod($module, $name);
        self::assertCount(1, $method->getAttributes(NoDiscard::class));
        $parameters = [];

        foreach ($method->getParameters() as $parameter) {
            $parameters[] = $parameter->getName();

            if (in_array($parameter->getName(), $sensitive, true)) {
                self::assertCount(1, $parameter->getAttributes(SensitiveParameter::class));
            }
        }

        self::assertSame($names, $parameters);
    }
}
