<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Unit;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\InvalidSecretException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Verify that Base32 import is unambiguous and respects the decoded key size.
 *
 * The accepted spelling may vary in letter case or legal padding. The binary credential must remain
 * identical across all accepted representations.
 */
final class SecretTest extends TestCase
{
    /**
     * Exercise every possible Base32 padding length and both boundaries of the binary size policy.
     *
     * @return void
     */
    public function testCanonicalFormsRoundTrip(): void
    {
        $factory = (new Authenticator())->secrets();

        foreach ([16, 17, 18, 19, 20, 32, 64, 1024] as $length) {
            $bytes = str_repeat("\xa5", $length);
            $encoded = $factory->fromBytes($bytes)->revealBase32();
            $padded = $encoded . str_repeat('=', (8 - strlen($encoded) % 8) % 8);
            self::assertMatchesRegularExpression('/\A[A-Z2-7]+\z/', $encoded);
            self::assertTrue(hash_equals($bytes, $factory->fromBase32(strtolower($encoded))->revealBytes()));
            self::assertTrue(hash_equals($bytes, $factory->fromBase32($padded)->revealBytes()));
        }
    }

    /**
     * Enumerate malformed padding, nonzero unused bits, invalid alphabet characters and size limits.
     *
     * @return iterable<string, array{string}> A descriptive identifier and the encoded input to reject.
     */
    public static function invalidEncodings(): iterable
    {
        $valid = str_repeat('A', 26);
        yield 'empty' => [''];
        yield 'invalid final group' => [str_repeat('A', 25)];
        yield 'short' => [str_repeat('A', 24)];
        yield 'long' => [str_repeat('A', 1640)];
        yield 'trailing bits' => [str_repeat('A', 25) . 'B'];
        yield 'internal padding' => [$valid . '=AAAAA'];
        yield 'padding length' => [$valid . '='];
        yield 'whitespace' => [$valid . ' '];
        yield 'invalid digits' => [$valid . '00'];
        yield 'redundant padding' => [str_repeat('A', 32) . '========'];
    }

    /**
     * Require the public exception type regardless of which decoding rule rejected the key.
     *
     * @param string $encoded Synthetic key with one deliberately invalid property.
     *
     * @return void
     */
    #[DataProvider('invalidEncodings')]
    public function testRejectsInvalidEncoding(string $encoded): void
    {
        $this->expectException(InvalidSecretException::class);
        (new Authenticator())->secrets()->fromBase32($encoded);
    }

    /**
     * Reject a binary key one byte above the maximum before it can reach a calculator.
     *
     * @return void
     */
    public function testRejectsOversizedRawKey(): void
    {
        $this->expectException(InvalidSecretException::class);
        (new Authenticator())->secrets()->fromBytes(str_repeat('x', 1025));
    }
}
