<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Plugins\Qr;

use IEXExchanger\Authenticator\Challenge\ScanChallenge;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\QrRenderingException;

/**
 * Select a local PNG backend when constructing a client for a trusted application.
 *
 * An implementation receives the entire registration or approval request. It must protect
 * the value and the resulting image equally, keep both in memory and leave the application's
 * output stream untouched. The verification resources run independently of image support.
 */
interface QrCodeRenderer
{
    /**
     * Encode the complete payload in a single, scannable symbol.
     *
     * Original escaping, decimal precision and letter case are significant. Reject any
     * input that cannot fit without modification and omit its contents from diagnostics.
     *
     * @param EnrollmentUri|ScanChallenge $payload Registration link, encrypted setup or pending operation.
     *
     * @return string Binary PNG ready for delivery to the intended user.
     *
     * @throws QrRenderingException If the backend is unavailable or a complete image cannot be produced.
     */
    public function renderPng(#[\SensitiveParameter] EnrollmentUri|ScanChallenge $payload): string;
}
