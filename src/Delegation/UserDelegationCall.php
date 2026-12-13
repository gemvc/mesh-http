<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Delegation;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;

/**
 * Per-call authenticated user for outbound Profile D. This is not a bearer token.
 *
 * @phpstan-type PermissionList list<string>
 */
final readonly class UserDelegationCall
{
    /**
     * @param PermissionList $requestedPermissions
     */
    public function __construct(
        public VerifiedUserContext $user,
        public int $sourceUserExpiresAt,
        public array $requestedPermissions,
        public ?string $tenant = null,
    ) {
        if ($this->sourceUserExpiresAt < 1) {
            throw new InvalidContractException('Source user authorization expiry cannot be established.');
        }
        if ($this->requestedPermissions === []) {
            throw new InvalidContractException('Delegated invocation requires explicit requested permissions.');
        }
    }
}
