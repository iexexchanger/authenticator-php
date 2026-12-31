<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Integration;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Challenge\ScanContext;
use IEXExchanger\Authenticator\Configuration;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\QrCapacityExceededException;
use IEXExchanger\Authenticator\Plugins\Qr\QrCodeRenderer;
use PHPUnit\Framework\TestCase;

/**
 * Verify the local image boundary for registration links and operation payloads.
 *
 * The image must be returned to the caller in memory. Optional dependencies and rendering failures
 * must remain isolated from the OTP calculators.
 */
final class QrCodeTest extends TestCase
{
    /**
     * Check the PNG signature and square image dimensions for both supported payload types.
     *
     * Rendering must leave the surrounding application's output buffer depth unchanged.
     *
     * @return void
     */
    public function testBuiltInRendererReturnsPng(): void
    {
        $authenticator = new Authenticator();
        $enrollment = $authenticator->scan->enroll('demo');
        $context = new ScanContext('demo', 10, 20);
        $operation = $authenticator->scan->forWithdrawal($context, '0.01', 'BTC', 'wallet');
        $level = ob_get_level();

        foreach ([$enrollment->uri, $operation] as $payload) {
            $png = $authenticator->qr->renderPng($payload);
            self::assertSame($level, ob_get_level());
            self::assertTrue(str_starts_with($png, "\x89PNG\r\n\x1a\n"));
            $size = getimagesizefromstring($png);
            self::assertIsArray($size);
            self::assertSame($size[0], $size[1]);
            self::assertSame(IMAGETYPE_PNG, $size[2]);
            $this->assertReadableMargin($png, $size[0]);
        }
    }

    /**
     * Check the four-module white border separating the three finder patterns from the page.
     *
     * The built-in encoder uses six pixels per module. Verify the inner corner of each
     * finder pattern alongside the adjacent white pixels without retaining the image.
     *
     * @param string $png In-memory output of the local rendering plugin.
     * @param int $size Width and height of the decoded square in pixels.
     *
     * @return void
     */
    private function assertReadableMargin(#[\SensitiveParameter] string $png, int $size): void
    {
        $image = imagecreatefromstring($png);
        self::assertNotFalse($image);

        $margin = 4 * 6;
        self::assertSame(0, $size % 6);
        self::assertSame(0xffffff, imagecolorat($image, $margin - 1, $margin));
        self::assertSame(0xffffff, imagecolorat($image, $margin, $margin - 1));
        self::assertSame(0, imagecolorat($image, $margin, $margin));
        self::assertSame(0, imagecolorat($image, $size - $margin - 1, $margin));
        self::assertSame(0, imagecolorat($image, $margin, $size - $margin - 1));
    }

    /**
     * Verify that the largest supported byte payload survives the full image pipeline.
     *
     * Keep an application buffer open around the renderer. The encoder must return the PNG
     * directly without consuming the caller's output or writing binary data into it.
     *
     * @return void
     */
    public function testExactCapacityPreservesCallerOutput(): void
    {
        $authenticator = new Authenticator();
        $uri = $this->registrationNearCapacity($authenticator, accountLength: 146);
        self::assertSame(2331, strlen($uri->reveal()));

        ob_start();

        try {
            echo 'application output';
            $png = $authenticator->qr->renderPng($uri);

            self::assertSame('application output', ob_get_contents());
            self::assertTrue(str_starts_with($png, "\x89PNG\r\n\x1a\n"));
        } finally {
            ob_end_clean();
        }
    }

    /**
     * Exercise a valid URI whose encoded size exceeds the QR capacity by exactly one byte.
     *
     * The renderer must report the capacity error without truncating the account label or secret.
     *
     * @return void
     */
    public function testOversizedRegistrationIsNotTruncated(): void
    {
        $authenticator = new Authenticator();
        $uri = $this->registrationNearCapacity($authenticator, accountLength: 147);
        self::assertSame(2332, strlen($uri->reveal()));

        $this->expectException(QrCapacityExceededException::class);
        $authenticator->qr->renderPng($uri);
    }

    /**
     * Verify that the configured renderer receives the original typed URI without another encoding
     * pass.
     *
     * @return void
     */
    public function testInjectedRendererIsUsed(): void
    {
        $renderer = $this->createMock(QrCodeRenderer::class);
        $authenticator = new Authenticator(new Configuration(qrRenderer: $renderer));
        $uri = $authenticator->totp->enroll('demo', 'account')->uri;

        $renderer->expects(self::once())->method('renderPng')->with(self::identicalTo($uri))->willReturn('image');
        self::assertSame('image', $authenticator->qr->renderPng($uri));
    }

    /**
     * Ensure a custom backend cannot become the default in a long-running application.
     *
     * @return void
     */
    public function testExplicitRendererIsScopedToOneSelection(): void
    {
        $first = $this->createStub(QrCodeRenderer::class);
        $second = $this->createStub(QrCodeRenderer::class);
        $issuer = new Authenticator(new Configuration(qrRenderer: $first));
        $reviewer = new Authenticator(new Configuration(qrRenderer: $second));
        $defaults = new Authenticator();

        self::assertSame($second, $reviewer->qr);
        self::assertSame($first, $issuer->qr);
        self::assertNotSame($first, $defaults->qr);
        self::assertNotSame($second, $defaults->qr);
    }

    /**
     * Build an importable registration whose canonical form has 2,185 bytes before the account name.
     *
     * The encoder escapes each exclamation mark and includes the issuer twice. Varying only the
     * unreserved account characters then changes the final size by exactly one byte per character.
     *
     * @param Authenticator $authenticator Entry point shared by the parser and the renderer.
     * @param int $accountLength Number of ASCII letters in the synthetic account name.
     *
     * @return EnrollmentUri The canonical link produced by the normal import process.
     */
    private function registrationNearCapacity(Authenticator $authenticator, int $accountLength): EnrollmentUri
    {
        $issuer = str_repeat('!', 80);
        $account = str_repeat('a', $accountLength);
        $secret = $authenticator->secrets->fromBytes(str_repeat('x', 1024));
        $uri = 'otpauth://totp/' . $issuer . ':' . $account . '?secret=' . $secret->revealBase32();

        return $authenticator->enrollment->parse($uri)->uri;
    }
}
