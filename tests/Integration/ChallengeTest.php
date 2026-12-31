<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Integration;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\AdminRole;
use IEXExchanger\Authenticator\Challenge\DestinationType;
use IEXExchanger\Authenticator\Challenge\RoleAction;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Challenge\SecurityAction;
use IEXExchanger\Authenticator\Challenge\SecurityFeature;
use IEXExchanger\Authenticator\Exception\InvalidChallengeException;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Check the exact visible fields of each supported operation before a device receives it.
 *
 * Separate cases cover malformed questions and issuance limits, without invoking an external service
 * or performing any real operation.
 */
final class ChallengeTest extends TestCase
{
    private const string REFERENCE_KEY = '12345678901234567890123456789012';
    private const string NONCE = '0123456789abcdef0123456789abcdef';

    /**
     * Reject unsupported operations even when the supplied answer covers the original bytes.
     *
     * The reference answers come from Python's hmac.digest using the public SHA-256 test key
     * and RFC 4226 truncation. A test using an unrelated answer would also pass if the SDK
     * accidentally stopped validating the device's operation grammar.
     *
     * @param string $operation The first six fields including the version and action discriminator.
     * @param string $response A fixed-width answer computed over the full synthetic request.
     *
     * @return void
     */
    #[TestWith(['IEX-SIGN-1|demo|WITHDRAW|45.12|USD|A-24', '69968477'], 'withdrawal in payment version')]
    #[TestWith(['IEX-SIGN-2|demo|PAY|45.12|USD|A-24', '67892831'], 'payment in action version')]
    #[TestWith(['IEX-SIGN-2|demo|PAYOUT|GRANT|IBAN|DE1234', '41621006'], 'invalid instruction')]
    #[TestWith(['IEX-SIGN-2|demo|SECURITY|ENABLE|MFA|other', '37099942'], 'unrelated target')]
    #[TestWith(['IEX-SIGN-2|demo|ADMIN|GRANT|OWNER|demo-2', '49990147'], 'unknown role')]
    #[TestWith(['IEX-SIGN-2|demo|WITHDRAW|0.0|USD|A-24', '67905444'], 'zero transfer')]
    #[TestWith(['IEX-SIGN-2|demo|UNKNOWN|SET|WALLET|A-24', '35426080'], 'unrecognized operation')]
    public function testOnlySupportedOperationsQualify(string $operation, string $response): void
    {
        $authenticator = new Authenticator();
        $secret = $authenticator->secrets->fromBytes(self::REFERENCE_KEY);
        $payload = $operation . '|' . self::NONCE . '|160';

        self::assertFalse($authenticator->scan->verify($secret, $payload, 'demo', $response, 40));
    }

    /**
     * Preserve a payment's exact spelling across repeated verifications.
     *
     * The two amounts have the same numeric value. A verifier that reformats the original
     * decimal string would accept the wrong answer or reject the correctly issued request.
     *
     * @return void
     */
    public function testDecimalPrecisionAndRepeatedCalls(): void
    {
        $authenticator = new Authenticator();
        $secret = $authenticator->secrets->fromBytes(self::REFERENCE_KEY);
        $operation = 'IEX-SIGN-1|demo|PAY|45.1200|USD|A-24|' . self::NONCE . '|160';

        self::assertTrue($authenticator->scan->verify($secret, $operation, 'demo', '77565937', 40));
        self::assertFalse($authenticator->scan->verify($secret, $operation, 'demo', '92618646', 40));
        self::assertTrue($authenticator->scan->verify($secret, $operation, 'demo', '77565937', 40));
    }

    /**
     * Distinguish the maximum representable deadline from text that would saturate on conversion.
     *
     * Each answer was calculated from the exact synthetic bytes using Python's HMAC implementation.
     * The deadline itself must remain exclusive even at the end of the supported integer range.
     *
     * @return void
     */
    public function testDeadlineMustFitWithoutRounding(): void
    {
        $authenticator = new Authenticator();
        $secret = $authenticator->secrets->fromBytes(self::REFERENCE_KEY);
        $scan = $authenticator->scan;
        $prefix = 'IEX-SIGN-1|demo|PAY|45.12|USD|A-24|' . self::NONCE . '|';
        $last = $prefix . '9223372036854775807';
        $overflow = $prefix . '9223372036854775808';

        self::assertTrue($scan->verify($secret, $last, 'demo', '74917600', PHP_INT_MAX - 1));
        self::assertFalse($scan->verify($secret, $last, 'demo', '74917600', PHP_INT_MAX));
        self::assertFalse($scan->verify($secret, $overflow, 'demo', '43946485', PHP_INT_MAX - 1));
        self::assertFalse($scan->verify($secret, $prefix . '0160', 'demo', '09224269', 40));
    }

    /**
     * Surface an incompatible credential even when a submission cannot match its expected format.
     *
     * Applications handle a configuration error separately from an incorrect user response.
     * The profile's key policy must remain effective for both challenge protocols.
     *
     * @param bool $useScan Choose which protocol receives the other protocol's key.
     *
     * @return void
     */
    #[TestWith([true], 'Scan')]
    #[TestWith([false], 'OCRA')]
    public function testCredentialSelectionPrecedesResponseComparison(bool $useScan): void
    {
        $authenticator = new Authenticator();
        $wrongKey = $authenticator->secrets->fromBytes($useScan ? '12345678901234567890' : self::REFERENCE_KEY);

        $this->expectException(InvalidSecretException::class);

        if ($useScan) {
            self::assertFalse($authenticator->scan->verify($wrongKey, '', 'demo', '', 0));

            return;
        }

        self::assertFalse($authenticator->ocra->verify($wrongKey, '', ''));
    }

    /**
     * Compare all five issued message prefixes with their protocol forms.
     *
     * The original amount precision, destination, role and service must survive serialization. Nonces
     * must be independent even when the same issuance context is reused.
     *
     * @return void
     */
    public function testIssuancePreservesAllFields(): void
    {
        $scan = (new Authenticator())->scan;
        $context = new ScanContext(serviceId: 'demo', unixSeconds: 40, expiresAt: 160);
        $operations = [
            'IEX-SIGN-1|demo|PAY|45.1200|USD|A-24' => $scan->forPayment($context, '45.1200', 'USD', 'A-24'),
            'IEX-SIGN-2|demo|WITHDRAW|0.01|BTC|wallet' => $scan->forWithdrawal($context, '0.01', 'BTC', 'wallet'),
            'IEX-SIGN-2|demo|PAYOUT|SET|IBAN|DE123' => $scan->forPayoutDestinationChange(
                $context,
                DestinationType::Iban,
                'DE123',
            ),
            'IEX-SIGN-2|demo|SECURITY|ENABLE|MFA|demo' => $scan->forSecurityChange(
                $context,
                SecurityAction::Enable,
                SecurityFeature::Mfa,
            ),
            'IEX-SIGN-2|demo|ADMIN|GRANT|EDITOR|demo-user' => $scan->forRoleChange(
                $context,
                RoleAction::Grant,
                AdminRole::Editor,
                'demo-user',
            ),
        ];
        $nonces = [];

        foreach ($operations as $prefix => $challenge) {
            $fields = explode('|', $challenge->revealPayload());
            self::assertCount(8, $fields);
            self::assertSame($prefix, implode('|', array_slice($fields, 0, 6)));
            self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $fields[6]);
            self::assertSame('160', $fields[7]);
            $nonces[] = $fields[6];
        }

        self::assertCount(5, array_unique($nonces));
    }

    /**
     * Exercise the largest representable transfer at the final second available for issuance.
     *
     * The issuer can use every permitted identifier character. A correctly framed request
     * must keep the same service ID, exact fractional precision and full target without
     * truncating any of them to stay inside the device message budget.
     *
     * @return void
     */
    public function testMaximumTransferFieldsFitWithoutTruncation(): void
    {
        $scan = (new Authenticator())->scan;
        $service = str_repeat('a', 90) . '._@-09';
        $destination = str_repeat('b', 96);
        $amount = '999999999999999999.000000000000000001';
        $context = new ScanContext($service, PHP_INT_MAX - 1, PHP_INT_MAX);

        $request = $scan->forWithdrawal($context, $amount, 'ABCDEFGHIJKL', $destination);
        $fields = explode('|', $request->revealPayload());

        self::assertSame($service, $fields[1]);
        self::assertSame($amount, $fields[3]);
        self::assertSame($destination, $fields[5]);
        self::assertSame((string) PHP_INT_MAX, $fields[7]);
    }

    /**
     * Reject destinations that require truncation or would alter message framing.
     *
     * The service and target use the same device alphabet. An invalid target must
     * prevent issuance even when the service and other operation fields are valid.
     *
     * @param string $destination Synthetic target that fails the identifier policy.
     *
     * @return void
     */
    #[TestWith([''], 'empty identifier')]
    #[TestWith(['demo|other'], 'field separator')]
    #[TestWith(["demo\n"], 'trailing newline')]
    public function testDestinationMustFitExactly(string $destination): void
    {
        $scan = (new Authenticator())->scan;
        $context = new ScanContext('demo', 0, 1);

        $this->expectException(InvalidChallengeException::class);
        $scan->forPayoutDestinationChange($context, DestinationType::Wallet, $destination);
    }

    /**
     * Require explicit rejection at exactly one byte over the destination limit.
     *
     * A request for a shorter identifier would represent a different target and
     * must never be produced silently by the payment resource.
     *
     * @return void
     */
    public function testOverlongDestinationIsRejected(): void
    {
        $scan = (new Authenticator())->scan;
        $context = new ScanContext('demo', 0, 1);

        $this->expectException(InvalidChallengeException::class);
        $scan->forPayment($context, '1', 'USD', str_repeat('x', 97));
    }

    /**
     * Enumerate noncanonical, zero and out-of-range amounts that must never be rounded for display.
     *
     * @return iterable<array{string}> Each record supplies one exact decimal input.
     */
    public static function invalidAmounts(): iterable
    {
        $invalidAmounts = [
            '0',
            '0.00',
            '01',
            '1e5',
            '1.',
            '.1',
            '0.0000000000000000001',
            str_repeat('1', 19),
            '1|2',
        ];

        foreach ($invalidAmounts as $amount) {
            yield [$amount];
        }
    }

    /**
     * Require issuance to fail before a device can receive a modified amount.
     *
     * @param string $amount Rejected representation from the decimal grammar cases.
     *
     * @return void
     */
    #[DataProvider('invalidAmounts')]
    public function testInvalidAmountIsRejected(string $amount): void
    {
        $context = new ScanContext('demo', 40, 41);
        $this->expectException(InvalidChallengeException::class);
        (new Authenticator())->scan->forPayment($context, $amount, 'USD', 'demo');
    }

    /**
     * Preserve the asset symbol exactly as the issuer supplies it.
     *
     * The device accepts two to twelve uppercase ASCII letters. Invalid symbols must
     * fail at issuance, before the caller receives an operation to display.
     *
     * @param string $asset Symbol outside the allowed length or alphabet.
     *
     * @return void
     */
    #[TestWith(['U'], 'too short')]
    #[TestWith(['ABCDEFGHIJKLM'], 'too long')]
    #[TestWith(['usd'], 'lowercase')]
    #[TestWith(['US1'], 'contains a digit')]
    public function testUnsupportedPaymentAsset(string $asset): void
    {
        $context = new ScanContext(serviceId: 'demo', unixSeconds: 40, expiresAt: 41);
        $scan = (new Authenticator())->scan;

        $this->expectException(InvalidChallengeException::class);
        $scan->forPayment($context, amount: '1.25', asset: $asset, recipient: 'demo');
    }

    /**
     * Check that a request with incomplete fields, a malformed deadline or an unsupported action cannot match.
     *
     * @return void
     */
    public function testInvalidOperationFormats(): void
    {
        $authenticator = new Authenticator();
        $scan = $authenticator->scan;
        $secret = $authenticator->secrets->fromBytes(self::REFERENCE_KEY);
        $payment = 'IEX-SIGN-1|demo|PAY|45.12|USD|A-24|0123456789abcdef0123456789abcdef|160';
        $invalidRequests = [
            'IEX-SIGN-1|demo',
            str_repeat('a', 385),
            $payment . '|extra',
            str_replace('A-24', 'invalid target', $payment),
            str_replace('01234567', '0123ABCD', $payment),
            str_replace('160', '0160', $payment),
            str_replace('160', '9223372036854775808', $payment),
            str_replace('SIGN-1', 'SIGN-3', $payment),
            str_replace('PAY', 'WITHDRAW', $payment),
            str_replace('SIGN-1', 'SIGN-2', $payment),
        ];

        foreach ($invalidRequests as $request) {
            $matches = $scan->verify(
                secret: $secret,
                originalPayload: $request,
                expectedServiceId: 'demo',
                response: '92618646',
                unixSeconds: 40,
            );

            self::assertFalse($matches);
        }
    }

    /**
     * Reject an operation with 121 seconds remaining, one second beyond the protocol maximum.
     *
     * @return void
     */
    public function testExpiryTooFarInFuture(): void
    {
        $this->expectException(InvalidChallengeException::class);
        new ScanContext('demo', 40, 161);
    }

    /**
     * Prevent an embedded field separator from changing the structure of an issued operation.
     *
     * @return void
     */
    public function testInvalidServiceId(): void
    {
        $this->expectException(InvalidChallengeException::class);
        new ScanContext('a|b', 40, 41);
    }

    /**
     * Keep zero-padded OCRA questions distinct from short, non-ASCII or partially numeric input.
     *
     * @return void
     */
    public function testMalformedQuestionsDoNotMatch(): void
    {
        $authenticator = new Authenticator();
        $secret = $authenticator->secrets->fromBytes('12345678901234567890');

        foreach (['', '0', '0000000', '00000000 ', 'abc', '００００００００'] as $question) {
            self::assertFalse($authenticator->ocra->verify($secret, $question, '237653'));
        }
    }
}
