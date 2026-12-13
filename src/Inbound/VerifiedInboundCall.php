<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Inbound;

use Gemvc\Mesh\Contracts\Delegation\VerifiedUserDelegation;
use Gemvc\Mesh\Contracts\Manifest\HttpEndpoint;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;

final readonly class VerifiedInboundCall
{
    public function __construct(
        public VerifiedWorkloadContext $workload,
        public HttpEndpoint $endpoint,
        public ApplicationPayload $payload,
        public string $requestBinding,
        public string $requestJti,
        public string $audience,
        public ?VerifiedUserDelegation $userDelegation = null,
    ) {
    }
}
