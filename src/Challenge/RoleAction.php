<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Specify the direction of an administrative role change.
 *
 * An ADMIN request binds this verb to the selected role and user identifier.
 * Persist the intended action with the pending request so a later change to the
 * account cannot turn one instruction into its opposite.
 */
enum RoleAction: string
{
    case Grant = 'GRANT';
    case Revoke = 'REVOKE';
}
