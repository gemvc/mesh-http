<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Http\Invoke\DestinationMembershipLookup;

final class FixedMembershipLookup implements DestinationMembershipLookup
{
    public function __construct(private readonly ?CredentialId $credentialId)
    {
    }

    public function credentialIdFor(NetworkId $network, ServiceId $serviceId, InstanceId $instanceId): ?CredentialId
    {
        return $this->credentialId;
    }
}
