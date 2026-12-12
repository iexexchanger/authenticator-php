<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Challenge;

/**
 * Distinguish granting a role from revoking it in an ADMIN request.
 *
 * The service selects this instruction before issuing the challenge. A response covers that choice
 * along with the role and target user.
 */
enum RoleAction: string
{
    case Grant = 'GRANT';
    case Revoke = 'REVOKE';
}
