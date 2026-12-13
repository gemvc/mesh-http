<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Routing;

use Gemvc\Mesh\Contracts\Exception\NoSuitableInstanceException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Destination\DestinationPolicyLookup;
use Gemvc\Mesh\Http\Destination\TransportPolicy;

final class StaticServiceCatalog implements DestinationPolicyLookup
{
    /** @var array<string, list<StaticPeer>> */
    private array $peers = [];

    public function add(StaticPeer $peer): void
    {
        $this->peers[$peer->definition->serviceId->value][] = $peer;
    }

    /**
     * @return list<StaticPeer>
     */
    public function peersFor(
        NetworkId $networkId,
        ServiceId $serviceId,
        HttpMethod $method,
        string $apiService,
        string $apiMethod,
        string $contractVersion,
        UtcTimestamp $now,
    ): array {
        $matches = [];
        foreach ($this->peers[$serviceId->value] ?? [] as $peer) {
            if ($peer->definition->networkId->value !== $networkId->value) {
                continue;
            }
            if ($peer->definition->contractVersion !== $contractVersion) {
                continue;
            }
            if ($peer->instance->isExpired($now)) {
                continue;
            }
            if ($now->isBefore($peer->definition->notBefore) || !$now->isBefore($peer->definition->notAfter)) {
                continue;
            }
            if ($peer->definition->findHttp($apiService, $apiMethod, $method) === null) {
                continue;
            }
            $matches[] = $peer;
        }
        if ($matches === []) {
            throw new NoSuitableInstanceException('No trusted HTTP instance is available for ' . $serviceId->value . '.');
        }

        return $matches;
    }

    public function peerByInstance(ServiceId $serviceId, InstanceId $instanceId): StaticPeer
    {
        foreach ($this->peers[$serviceId->value] ?? [] as $peer) {
            if ($peer->instance->instanceId->value === $instanceId->value) {
                return $peer;
            }
        }

        throw new NoSuitableInstanceException('HTTP instance is not in local configuration.');
    }

    public function policyFor(ServiceId $serviceId, InstanceId $instanceId): TransportPolicy
    {
        return $this->peerByInstance($serviceId, $instanceId)->policy;
    }
}
