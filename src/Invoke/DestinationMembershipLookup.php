<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Invoke;

use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/**
 * Maps a selected instance to a locally known membership credential id.
 *
 * This is not a remote identity lookup and not a Registry query.
 */
interface DestinationMembershipLookup
{
    public function credentialIdFor(NetworkId $network, ServiceId $serviceId, InstanceId $instanceId): ?CredentialId;
}
