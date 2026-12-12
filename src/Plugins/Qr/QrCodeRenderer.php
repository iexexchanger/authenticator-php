<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Plugins\Qr;

use IEXExchanger\Authenticator\Challenge\ScanChallenge;
use IEXExchanger\Authenticator\Enrollment\EnrollmentUri;
use IEXExchanger\Authenticator\Exception\QrRenderingException;

/**
 * Render a setup link or an issued operation using a trusted local image backend.
 *
 * An implementation can see the complete input, including enrollment key material. Keep rendering
 * local and avoid caching, logging or persisting the payload.
 */
interface QrCodeRenderer
{
    /**
     * Return PNG bytes without modifying the supplied payload or writing to the caller's output
     * stream.
     *
     * @param EnrollmentUri|ScanChallenge $payload A setup link or the original operation for device review.
     *
     * @return string PNG image bytes that require the same protection as the supplied value.
     *
     * @throws QrRenderingException If the complete input cannot be encoded or rendered.
     */
    public function renderPng(#[\SensitiveParameter] EnrollmentUri|ScanChallenge $payload): string;
}
