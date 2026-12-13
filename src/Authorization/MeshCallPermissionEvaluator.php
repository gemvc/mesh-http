<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Authorization;

use Gemvc\Mesh\Contracts\Security\AuthorizationDecision;
use Gemvc\Mesh\Contracts\Security\AuthorizationPolicy;
use Gemvc\Mesh\Contracts\Security\AuthRequirement;
use Gemvc\Mesh\Contracts\Security\DelegatedUserContext;
use Gemvc\Mesh\Contracts\Security\PermissionEvaluator;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;

/**
 * Endpoint requirement check after Mesh authentication.
 *
 * Public still requires a verified Mesh workload (or delegated presenter). Roles are not permissions.
 * Resource ownership stays in the application.
 */
final class MeshCallPermissionEvaluator implements PermissionEvaluator
{
    public function evaluate(
        VerifiedUserContext|VerifiedWorkloadContext|DelegatedUserContext $subject,
        AuthorizationPolicy $policy,
    ): AuthorizationDecision {
        return match ($policy->requirement) {
            AuthRequirement::Public, AuthRequirement::Workload => $this->hasWorkload($subject)
                ? AuthorizationDecision::Allow
                : AuthorizationDecision::Deny,
            AuthRequirement::User, AuthRequirement::UserAndWorkload => $subject instanceof DelegatedUserContext
                ? AuthorizationDecision::Allow
                : AuthorizationDecision::Deny,
        };
    }

    private function hasWorkload(VerifiedUserContext|VerifiedWorkloadContext|DelegatedUserContext $subject): bool
    {
        return $subject instanceof VerifiedWorkloadContext || $subject instanceof DelegatedUserContext;
    }
}
