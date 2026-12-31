<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Exception;

/**
 * Report a missing prerequisite of the optional local image backend.
 *
 * A host may supply a trusted renderer when constructing its client or install
 * the required encoder and extensions. Generating and checking codes remains
 * independent of the image backend.
 */
final class QrRendererUnavailableException extends QrRenderingException
{
}
