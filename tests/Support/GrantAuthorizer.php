<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Identity\Enrollment\EnrollmentAuthorizer;

final class GrantAuthorizer implements EnrollmentAuthorizer
{
    /**
     * @return list<NodeCapability>
     */
    public function grant(EnrollmentRequest $request): array
    {
        return [NodeCapability::Business, NodeCapability::SynchronousCommunication];
    }

    public function permitRenewal(MembershipCredential $current): void
    {
    }
}
