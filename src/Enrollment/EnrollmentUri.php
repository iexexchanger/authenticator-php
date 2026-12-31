<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Enrollment;

use IEXExchanger\Authenticator\Internal\SensitiveString;

/**
 * Protect the exact setup payload until a trusted component needs its bytes.
 *
 * A plain setup URI exposes the entire credential. A sealed IEXSETUP1 payload
 * belongs on the QR channel alone and requires a separate unlock value.
 */
final readonly class EnrollmentUri extends SensitiveString
{
    /**
     * Preserve a completed wire payload without another encoding pass.
     *
     * This wrapper does not classify or validate untrusted text. The enrollment
     * reader performs those checks before producing a canonical link.
     *
     * @internal Created by the enrollment codec or setup envelope writer.
     *
     * @param string $uri Canonical registration link or authenticated setup payload.
     */
    public function __construct(#[\SensitiveParameter] string $uri)
    {
        parent::__construct($uri);
    }

    /**
     * Release the exact payload for a client or an in-process renderer.
     *
     * The unwrapped value is sensitive. Keep it out of remote image services,
     * browser history, analytics and application logs.
     *
     * @return string Unmodified setup bytes ready for the intended delivery channel.
     */
    public function reveal(): string
    {
        return $this->contents();
    }
}
