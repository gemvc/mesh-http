<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Invoke;

use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/**
 * Process-local index of verified memberships keyed by network, service, and instance.
 * Callers populate it from the same directory they already trust.
 */
final class DestinationMembershipIndex implements DestinationMembershipLookup
{
    /** @var array<string, CredentialId> */
    private array $ids = [];

    public function remember(MembershipCredential $credential): void
    {
        $this->ids[$this->key($credential->networkId, $credential->serviceId, $credential->instanceId)] = $credential->credentialId;
    }

    public function credentialIdFor(NetworkId $network, ServiceId $serviceId, InstanceId $instanceId): ?CredentialId
    {
        return $this->ids[$this->key($network, $serviceId, $instanceId)] ?? null;
    }

    private function key(NetworkId $network, ServiceId $serviceId, InstanceId $instanceId): string
    {
        return $network->value . "\0" . $serviceId->value . "\0" . $instanceId->value;
    }
}
