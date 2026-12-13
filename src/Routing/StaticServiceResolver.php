<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Routing;

use Gemvc\Mesh\Contracts\Discovery\ResolvedTarget;
use Gemvc\Mesh\Contracts\Discovery\ResolveQuery;
use Gemvc\Mesh\Contracts\Discovery\ServiceResolver;
use Gemvc\Mesh\Contracts\Exception\NoSuitableInstanceException;
use Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException;
use Gemvc\Mesh\Contracts\Health\InstanceSelector;
use Gemvc\Mesh\Contracts\Health\SelectionPolicy;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Manifest\TransportKind;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;

final class StaticServiceResolver implements ServiceResolver
{
    public function __construct(
        private readonly StaticServiceCatalog $catalog,
        private readonly InstanceSelector $selector,
        private readonly NetworkId $networkId,
    ) {
    }

    public function resolve(ResolveQuery $query, string $apiService, string $apiMethod): ResolvedTarget
    {
        foreach (HttpMethod::cases() as $method) {
            try {
                return $this->resolveMethod($query, $apiService, $apiMethod, $method);
            } catch (NoSuitableInstanceException) {
                continue;
            }
        }

        throw new NoSuitableInstanceException('No trusted HTTP instance is available.');
    }

    public function resolveRoute(ResolveQuery $query, LogicalRoute $route): ResolvedTarget
    {
        if ($route->serviceId->value !== $query->serviceId->value) {
            throw new RouteNotRegisteredException('Logical route service does not match the resolve query.');
        }

        return $this->resolveMethod($query, $route->apiService, $route->apiMethod, $route->httpMethod);
    }

    public function catalog(): StaticServiceCatalog
    {
        return $this->catalog;
    }

    private function resolveMethod(
        ResolveQuery $query,
        string $apiService,
        string $apiMethod,
        HttpMethod $method,
    ): ResolvedTarget {
        if ($query->transport !== TransportKind::Http) {
            throw new NoSuitableInstanceException('HTTP resolver cannot select a non-HTTP transport.');
        }
        if ($query->requiredCapability !== NodeCapability::SynchronousCommunication) {
            throw new NoSuitableInstanceException('HTTP resolver requires synchronous_communication.');
        }
        $peers = $this->catalog->peersFor(
            $this->networkId,
            $query->serviceId,
            $method,
            $apiService,
            $apiMethod,
            $query->contractVersion,
            $query->now,
        );
        $candidates = [];
        foreach ($peers as $peer) {
            $candidates[] = $peer->instance;
        }
        $selected = $this->selector->select($candidates, [], SelectionPolicy::FirstReady, $query->now);

        return new ResolvedTarget($selected, $this->endpoint($peers, $selected, $apiService, $apiMethod, $method));
    }

    /**
     * @param list<StaticPeer> $peers
     */
    private function endpoint(
        array $peers,
        InstanceRecord $instance,
        string $apiService,
        string $apiMethod,
        HttpMethod $method,
    ): \Gemvc\Mesh\Contracts\Manifest\HttpEndpoint {
        foreach ($peers as $peer) {
            if ($peer->instance->instanceId->value !== $instance->instanceId->value) {
                continue;
            }
            $endpoint = $peer->definition->findHttp($apiService, $apiMethod, $method);
            if ($endpoint === null) {
                throw new RouteNotRegisteredException('HTTP endpoint is not published.');
            }

            return $endpoint;
        }

        throw new NoSuitableInstanceException('Selected HTTP instance is not in local configuration.');
    }
}
