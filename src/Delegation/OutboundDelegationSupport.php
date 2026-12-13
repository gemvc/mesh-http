<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\RolePermissionMap;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationIssuer;

/**
 * Optional outbound Profile D configuration. Absence preserves workload-only invoke().
 *
 * `allowPlainHttpDelegation` is disabled by default and lacks confidentiality when enabled.
 */
final readonly class OutboundDelegationSupport
{
    public function __construct(
        public SignedDocument $signedGrant,
        public DelegatorGrant $grant,
        public Rs256UserDelegationIssuer $issuer,
        public RolePermissionMap $rolePermissions,
        public bool $allowPlainHttpDelegation = false,
    ) {
    }
}
