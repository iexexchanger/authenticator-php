<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * List the administrative roles a Scan device can display for approval.
 *
 * The selected value is authenticated together with the grant or revoke action and the identifier of
 * the affected user.
 */
enum AdminRole: string
{
    case Auditor = 'AUDITOR';
    case Editor = 'EDITOR';
}
