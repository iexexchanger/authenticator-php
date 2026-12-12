<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Plugins\Qr;

use BaconQrCode\Common\ErrorCorrectionLevel;
use BaconQrCode\Encoder\Encoder;
use BaconQrCode\Renderer\GDLibRenderer;
use IEXExchanger\Authenticator\Challenge\ScanChallenge;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\QrCapacityExceededException;
use IEXExchanger\Authenticator\Exception\QrRendererUnavailableException;
use IEXExchanger\Authenticator\Exception\QrRenderingException;
use Throwable;

/**
 * Render a complete registration or operation QR code using an optional local GD backend.
 *
 * The matrix is scaled by an integer number of pixels per module. A four-module quiet zone keeps the
 * outer patterns separate from surrounding content.
 */
final readonly class LocalPngRenderer implements QrCodeRenderer
{
    // A version 40 QR at level M holds up to 2,331 bytes in one segment without ECI.
    private const int MAX_BYTES = 2331;
    private const int MARGIN = 4;
    private const int MODULE_PIXELS = 6;

    /**
     * Encode the canonical ASCII payload as a single byte segment with error correction level M.
     *
     * The encoder and GD are loaded only for this operation. A rendering failure leaves the caller's
     * output buffers intact and omits third-party diagnostics that might contain input data.
     *
     * @param EnrollmentUri|ScanChallenge $payload The complete link or operation to encode.
     *
     * @return string PNG bytes held in memory. Protect them like the original payload.
     *
     * @throws QrRendererUnavailableException If the optional encoder or a required extension is missing.
     * @throws QrCapacityExceededException If the entire payload cannot fit at the selected correction level.
     * @throws QrRenderingException If matrix construction or PNG rendering fails.
     */
    public function renderPng(#[\SensitiveParameter] EnrollmentUri|ScanChallenge $payload): string
    {
        $data = $payload instanceof EnrollmentUri ? $payload->reveal() : $payload->revealPayload();

        if (strlen($data) > self::MAX_BYTES) {
            throw new QrCapacityExceededException('The complete payload does not fit in a QR code.');
        }

        if (!class_exists(Encoder::class) || !class_exists(GDLibRenderer::class)) {
            throw new QrRendererUnavailableException('Install bacon/bacon-qr-code ^3.1 to render PNG images.');
        }

        $hasPngSupport = extension_loaded('gd') && function_exists('imagepng');

        if (!$hasPngSupport || !extension_loaded('iconv') || !extension_loaded('ctype')) {
            throw new QrRendererUnavailableException('The PNG renderer requires GD with PNG, Iconv and Ctype.');
        }

        $initialLevel = ob_get_level();

        try {
            $qrCode = Encoder::encode($data, ErrorCorrectionLevel::M());
            $width = $qrCode->getMatrix()->getWidth() + 2 * self::MARGIN;
            $renderer = new GDLibRenderer($width * self::MODULE_PIXELS, self::MARGIN);
            $png = $renderer->render($qrCode);
        } catch (Throwable) {
            throw new QrRenderingException('Local QR rendering failed.');
        } finally {
            // A failed GD call may leave its own buffer open. Preserve all caller-owned buffers.
            while (ob_get_level() > $initialLevel) {
                if (!ob_end_clean()) {
                    throw new QrRenderingException('Unable to close the QR output buffer.');
                }
            }
        }

        if (!str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
            throw new QrRenderingException('The renderer returned an invalid PNG.');
        }

        return $png;
    }
}
