<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Identify the access level proposed in a Scan role change.
 *
 * The device displays the selected role together with the affected account and
 * direction of the change. Keep any application-specific permission mapping in
 * the host and request only roles the device can present unambiguously.
 */
enum AdminRole: string
{
    case Auditor = 'AUDITOR';
    case Editor = 'EDITOR';
}
