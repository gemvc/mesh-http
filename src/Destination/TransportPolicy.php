<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Destination;

use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/** Local policy for one statically configured instance. Addresses are not credentials. */
final readonly class TransportPolicy
{
    public function __construct(
        public ServiceId $serviceId,
        public InstanceId $instanceId,
        public string $baseUrl,
        public bool $allowPlainHttp,
    ) {
    }
}
