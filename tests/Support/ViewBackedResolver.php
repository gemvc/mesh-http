<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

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
use Gemvc\Mesh\Contracts\Registry\ServiceView;

/** Registry-backed discovery stand-in. Uses only published ServiceResolver. */
final class ViewBackedResolver implements ServiceResolver
{
    public function __construct(
        private readonly ServiceView $view,
        private readonly InstanceSelector $selector,
        private readonly NetworkId $networkId,
    ) {
    }

    public function resolve(ResolveQuery $query, string $apiService, string $apiMethod): ResolvedTarget
    {
        if ($query->serviceId->value !== $this->view->definition->serviceId->value) {
            throw new NoSuitableInstanceException('Service view does not match the resolve query.');
        }
        if ($this->view->definition->networkId->value !== $this->networkId->value) {
            throw new NoSuitableInstanceException('Service view is outside this network.');
        }
        if ($query->transport !== TransportKind::Http) {
            throw new NoSuitableInstanceException('HTTP resolver cannot select a non-HTTP transport.');
        }
        if ($query->requiredCapability !== NodeCapability::SynchronousCommunication) {
            throw new NoSuitableInstanceException('HTTP resolver requires synchronous_communication.');
        }
        $endpoint = $this->view->definition->findHttp($apiService, $apiMethod, HttpMethod::Post);
        if ($endpoint === null) {
            throw new RouteNotRegisteredException('HTTP endpoint is not published.');
        }
        $selected = $this->selector->select($this->view->instances, [], SelectionPolicy::FirstReady, $query->now);

        return new ResolvedTarget($selected, $endpoint);
    }
}
