<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Challenge;

use IEXExchanger\Authenticator\Challenge\AdminRole;
use IEXExchanger\Authenticator\Challenge\DestinationType;
use IEXExchanger\Authenticator\Challenge\RoleAction;
use IEXExchanger\Authenticator\Challenge\SecurityAction;
use IEXExchanger\Authenticator\Challenge\SecurityFeature;

/**
 * Pair each supported device operation with its exact protocol version and field grammar.
 *
 * The same case supplies the action tag during issuance and resolves it during verification.
 * Both exhaustive matches must be extended deliberately when the device gains a new operation.
 * Unknown action tags never reach the response calculator.
 *
 * @internal
 */
enum ScanOperation: string
{
    case Payment = 'PAY';
    case Withdrawal = 'WITHDRAW';
    case PayoutDestination = 'PAYOUT';
    case Security = 'SECURITY';
    case Role = 'ADMIN';

    /**
     * Select the only version in which the device recognizes this action tag.
     *
     * Payments and withdrawals share the same decimal grammar. Their different message
     * versions ensure the device presents the intended operation to the reviewer.
     *
     * @return string Exact prefix used for encoding and validating the first field.
     */
    public function version(): string
    {
        return match ($this) {
            self::Payment => 'IEX-SIGN-1',
            self::Withdrawal, self::PayoutDestination, self::Security, self::Role => 'IEX-SIGN-2',
        };
    }

    /**
     * Check the three operation-specific fields as a unit before displaying or comparing them.
     *
     * Every operation names a complete target. Account protection changes must name the
     * enrolled service itself, while other operations can refer to a separate destination.
     *
     * @param string $instruction Decimal amount or operation verb as it appears in the payload.
     * @param string $unit Asset symbol, destination type, feature or role.
     * @param string $target Complete service, user or destination identifier.
     * @param string $serviceId Trusted service identifier for this enrollment.
     *
     * @return bool True only when every field has a defined meaning for this action.
     */
    public function accepts(
        #[\SensitiveParameter] string $instruction,
        #[\SensitiveParameter] string $unit,
        #[\SensitiveParameter] string $target,
        #[\SensitiveParameter] string $serviceId,
    ): bool {
        if (!ScanRules::isIdentifier($target)) {
            return false;
        }

        return match ($this) {
            self::Payment, self::Withdrawal => self::acceptsTransfer($instruction, $unit),
            self::PayoutDestination => $instruction === 'SET' && DestinationType::tryFrom($unit) !== null,
            self::Security => $target === $serviceId
                && SecurityAction::tryFrom($instruction) !== null
                && SecurityFeature::tryFrom($unit) !== null,
            self::Role => RoleAction::tryFrom($instruction) !== null && AdminRole::tryFrom($unit) !== null,
        };
    }

    /**
     * Decide whether a transfer can be displayed without a precision or case conversion.
     *
     * The decimal part on either side of the point fits 18 digits. A zero integer part is
     * permitted only with a nonzero fraction. A digit test retains significant trailing zeros
     * and avoids interpreting the amount as a machine number.
     *
     * @param string $amount Original positive decimal amount in the issuer's chosen precision.
     * @param string $asset Asset symbol in two through twelve uppercase ASCII letters.
     *
     * @return bool Whether the transfer has an exact, supported display representation.
     */
    private static function acceptsTransfer(
        #[\SensitiveParameter] string $amount,
        #[\SensitiveParameter] string $asset,
    ): bool {
        if (strlen($asset) > 12 || preg_match('/\A[A-Z]{2,12}\z/', $asset) !== 1) {
            return false;
        }

        if (strlen($amount) > 37 || preg_match('/\A(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?\z/', $amount) !== 1) {
            return false;
        }

        return preg_match('/[1-9]/', $amount) === 1;
    }
}
