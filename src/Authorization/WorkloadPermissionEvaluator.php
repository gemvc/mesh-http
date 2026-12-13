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
 * Inter-node HTTP still authenticates the workload when the endpoint is public.
 * End-user authentication is not implemented. Resource ownership stays in the application.
 */
final class WorkloadPermissionEvaluator implements PermissionEvaluator
{
    public function evaluate(
        VerifiedUserContext|VerifiedWorkloadContext|DelegatedUserContext $subject,
        AuthorizationPolicy $policy,
    ): AuthorizationDecision {
        if (!$subject instanceof VerifiedWorkloadContext) {
            return AuthorizationDecision::Deny;
        }

        return match ($policy->requirement) {
            AuthRequirement::Public, AuthRequirement::Workload => AuthorizationDecision::Allow,
            AuthRequirement::User, AuthRequirement::UserAndWorkload => AuthorizationDecision::Deny,
        };
    }
}
