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
use IEXExchanger\Authenticator\Internal\Qr\QrCapacity;
use Throwable;

/**
 * Convert an issued registration or challenge into an in-memory PNG with the optional GD backend.
 *
 * The renderer has no constructor dependencies. Backend discovery happens only when a caller
 * requests an image, allowing verification-only clients to run without the encoder and GD.
 * The complete payload is handed to one local encoder invocation and never cached here.
 */
final readonly class LocalPngRenderer implements QrCodeRenderer
{
    private const int QUIET_ZONE_MODULES = 4;
    private const int PIXELS_PER_MODULE = 6;
    private const string PNG_HEADER = "\x89PNG\r\n\x1a\n";
    private const string PNG_END = "\x00\x00\x00\x00IEND\xae\x42\x60\x82";

    /**
     * Render an exact payload after checking the shared single-symbol capacity.
     *
     * The returned PNG contains the same information as the original setup link or
     * operation. Display it only to the intended user and prevent caching in the host.
     *
     * @param EnrollmentUri|ScanChallenge $payload Complete ASCII message prepared by the SDK.
     *
     * @return string Binary PNG with a four-module white border on every side.
     *
     * @throws QrCapacityExceededException If the payload is too large for one level M symbol.
     * @throws QrRendererUnavailableException If the encoder or required image functions are unavailable.
     * @throws QrRenderingException If encoding fails or the backend returns an incomplete PNG.
     */
    public function renderPng(#[\SensitiveParameter] EnrollmentUri|ScanChallenge $payload): string
    {
        $bytes = match (true) {
            $payload instanceof EnrollmentUri => $payload->reveal(),
            $payload instanceof ScanChallenge => $payload->revealPayload(),
        };

        if (strlen($bytes) > QrCapacity::MAX_BYTES) {
            throw new QrCapacityExceededException('The complete payload does not fit in a QR code.');
        }

        self::requireBackend();
        $png = self::encode($bytes);

        if (!str_starts_with($png, self::PNG_HEADER) || !str_ends_with($png, self::PNG_END)) {
            throw new QrRenderingException('The local renderer did not produce a complete PNG.');
        }

        return $png;
    }

    /**
     * Resolve package and extension requirements at the point where image support is needed.
     *
     * Check the exported PNG function separately because GD builds can differ in format
     * support. The encoder also relies on Ctype and Iconv for its byte-mode preparation.
     *
     * @return void Returns normally once the local backend can be invoked.
     *
     * @throws QrRendererUnavailableException If an optional package or extension is missing.
     */
    private static function requireBackend(): void
    {
        if (!class_exists(Encoder::class) || !class_exists(GDLibRenderer::class)) {
            throw new QrRendererUnavailableException('Install bacon/bacon-qr-code ^3.1 to render PNG images.');
        }

        if (!extension_loaded('gd') || !function_exists('imagepng')) {
            throw new QrRendererUnavailableException('The local renderer requires GD with PNG support.');
        }

        if (!extension_loaded('iconv') || !extension_loaded('ctype')) {
            throw new QrRendererUnavailableException('The local QR encoder requires Iconv and Ctype.');
        }
    }

    /**
     * Isolate third-party encoding and preserve every output buffer owned by the caller.
     *
     * An integral scale keeps the module edges aligned to physical pixels. GD writes
     * through a private output buffer. If rendering fails, remove only buffers opened
     * by this invocation and discard backend diagnostics that may include input data.
     *
     * @param string $bytes Complete payload that has passed the level M byte budget.
     *
     * @return string Bytes produced by the local PNG encoder.
     *
     * @throws QrRenderingException If the backend fails or leaves a buffer that cannot be closed.
     */
    private static function encode(#[\SensitiveParameter] string $bytes): string
    {
        $callerBufferDepth = ob_get_level();

        try {
            $symbol = Encoder::encode($bytes, ErrorCorrectionLevel::M());
            $modules = $symbol->getMatrix()->getWidth() + 2 * self::QUIET_ZONE_MODULES;
            $pixels = $modules * self::PIXELS_PER_MODULE;
            $backend = new GDLibRenderer($pixels, self::QUIET_ZONE_MODULES);

            return $backend->render($symbol);
        } catch (Throwable) {
            throw new QrRenderingException('Local QR rendering failed.');
        } finally {
            while (ob_get_level() > $callerBufferDepth) {
                if (!ob_end_clean()) {
                    throw new QrRenderingException('The local QR output buffer could not be closed.');
                }
            }
        }
    }
}
