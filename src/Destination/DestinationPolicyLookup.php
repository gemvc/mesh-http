<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Destination;

use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/**
 * Local, operator-authorized transport policy for one destination instance.
 *
 * Discovery metadata must not supply TLS verification flags or destination
 * restrictions. Implementations are local configuration, not Registry views.
 */
interface DestinationPolicyLookup
{
    public function policyFor(ServiceId $serviceId, InstanceId $instanceId): TransportPolicy;
}
