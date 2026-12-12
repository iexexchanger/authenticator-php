<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * The optional PNG backend or one of its required extensions is unavailable.
 *
 * Enrollment and code verification remain usable. The caller can provide another trusted
 * implementation of the QR rendering contract.
 */
final class QrRendererUnavailableException extends QrRenderingException
{
}
