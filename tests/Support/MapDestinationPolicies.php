<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Http\Destination\DestinationPolicyLookup;
use Gemvc\Mesh\Http\Destination\TransportPolicy;

final class MapDestinationPolicies implements DestinationPolicyLookup
{
    /** @var array<string, TransportPolicy> */
    private array $policies = [];

    public function add(TransportPolicy $policy): void
    {
        $this->policies[$policy->serviceId->value . "\0" . $policy->instanceId->value] = $policy;
    }

    public function policyFor(ServiceId $serviceId, InstanceId $instanceId): TransportPolicy
    {
        $policy = $this->policies[$serviceId->value . "\0" . $instanceId->value] ?? null;
        if (!$policy instanceof TransportPolicy) {
            throw new TransportException('Destination transport policy is missing.');
        }

        return $policy;
    }
}
