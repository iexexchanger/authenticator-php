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
        $scan = (new Authenticator())->scan();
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
        (new Authenticator())->scan()->forPayment($context, $amount, 'USD', 'demo');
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
        $scan = (new Authenticator())->scan();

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
        $scan = $authenticator->scan();
        $secret = $authenticator->secrets()->fromBytes('12345678901234567890123456789012');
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
            $matches = $scan->verifyResponse(
                secret: $secret,
                originalPayload: $request,
                expectedServiceId: 'demo',
                submittedResponse: '92618646',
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
        $secret = $authenticator->secrets()->fromBytes('12345678901234567890');

        foreach (['', '0', '0000000', '00000000 ', 'abc', '００００００００'] as $question) {
            self::assertFalse($authenticator->ocra()->verifyResponse($secret, $question, '237653'));
        }
    }
}
