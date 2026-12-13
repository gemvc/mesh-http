<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Routing;

use Gemvc\Mesh\Contracts\Manifest\ServiceDefinition;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Http\Destination\TransportPolicy;

final readonly class StaticPeer
{
    public function __construct(
        public ServiceDefinition $definition,
        public InstanceRecord $instance,
        public TransportPolicy $policy,
    ) {
        if ($definition->serviceId->value !== $instance->serviceId->value) {
            throw new \InvalidArgumentException('Peer definition and instance service ids must match.');
        }
        if ($definition->revision->value !== $instance->definitionRevision->value) {
            throw new \InvalidArgumentException('Peer instance must name the configured definition revision.');
        }
    }
}
