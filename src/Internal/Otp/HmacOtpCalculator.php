<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Internal\Otp;

use IEXExchanger\Authenticator\Exception\CodeGenerationException;
use IEXExchanger\Authenticator\Exception\InvalidCounterException;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Secret\SharedSecret;

/**
 * Bind a numeric OTP algorithm to the width and digest selected at enrollment.
 *
 * TOTP and HOTP differ in the source of their moving factor. Once a step
 * or counter is known, both follow the same RFC 4226 calculation. OCRA and
 * Scan supply their own messages and share only the final decimal encoding.
 *
 * @internal
 */
final readonly class HmacOtpCalculator implements MovingFactorCode
{
    /**
     * Retain public settings only so one resource can serve independent credentials.
     *
     * The parent resource validates the profile before creating this encoder.
     * Neither a clock nor a previous match affects the selected digest or width.
     *
     * @param HmacAlgorithm $algorithm Digest agreed with the device.
     * @param int $width Validated decimal width of the numeric profile.
     */
    public function __construct(private HmacAlgorithm $algorithm, public int $width)
    {
    }

    /**
     * Encode the counter as eight big-endian bytes, including its leading zero bytes.
     *
     * PHP's J format accepts signed input and would wrap a negative position.
     * Reject it before encoding while allowing a standalone calculation at PHP_INT_MAX.
     *
     * @param SharedSecret $secret Original binary HOTP or TOTP key.
     * @param int $position Time step or event number supplied by the resource.
     *
     * @return string Decimal OTP at this position, padded to the configured width.
     *
     * @throws InvalidCounterException If the position precedes zero.
     * @throws CodeGenerationException If the digest cannot be truncated.
     */
    public function calculate(#[\SensitiveParameter] SharedSecret $secret, int $position): string
    {
        if ($position < 0) {
            throw new InvalidCounterException('The counter must be non-negative.');
        }

        return self::forMessage(
            secret: $secret,
            message: pack('J', $position),
            algorithm: $this->algorithm,
            digits: $this->width,
        );
    }

    /**
     * Apply RFC 4226 dynamic truncation to a protocol's complete binary message.
     *
     * The low nibble of the last digest byte selects a four-byte word. All
     * supported digests accommodate the highest possible offset. Reading the
     * word in network order and clearing its sign bit yields a 31-bit integer
     * that has the same decimal representation on every supported machine.
     *
     * @param SharedSecret $secret Profile-checked key shared with the device.
     * @param string $message Protocol bytes in their original order, without text conversion.
     * @param HmacAlgorithm $algorithm HMAC digest mandated by the protocol.
     * @param int $digits Validated decimal width, including any leading zeros.
     *
     * @return string Exactly the requested number of decimal characters.
     *
     * @throws CodeGenerationException If the binary word cannot be decoded.
     */
    public static function forMessage(
        #[\SensitiveParameter] SharedSecret $secret,
        #[\SensitiveParameter] string $message,
        HmacAlgorithm $algorithm,
        int $digits,
    ): string {
        $digest = hash_hmac($algorithm->value, $message, $secret->revealBytes(), binary: true);
        $offset = ord($digest[-1]) & 0x0f;
        $word = unpack('Nvalue', $digest, $offset);

        if ($word === false || !is_int($word['value'])) {
            throw new CodeGenerationException('Cannot decode the OTP digest.');
        }

        $unsigned = $word['value'] & 0x7fff_ffff;
        $decimal = $unsigned % (10 ** $digits);

        return str_pad((string) $decimal, $digits, '0', STR_PAD_LEFT);
    }
}
