<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Destination;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/**
 * Local policy for one statically configured instance.
 *
 * Addresses are not credentials. `allowedPeerAddresses` is an optional operator
 * pin of connected IPs so DNS answers cannot diverge from the configured set.
 * An empty list means no IP pin: Docker DNS names and private hostnames stay valid.
 */
final readonly class TransportPolicy
{
    /**
     * @param list<string> $allowedPeerAddresses
     */
    public function __construct(
        public ServiceId $serviceId,
        public InstanceId $instanceId,
        public string $baseUrl,
        public bool $allowPlainHttp,
        public ?string $tlsCaFile = null,
        public array $allowedPeerAddresses = [],
    ) {
        if ($tlsCaFile !== null && ($tlsCaFile === '' || str_contains($tlsCaFile, "\0"))) {
            throw new TransportException('TLS CA file path is invalid.');
        }
        foreach ($allowedPeerAddresses as $address) {
            if (filter_var($address, FILTER_VALIDATE_IP) === false) {
                throw new TransportException('Peer address pins must be IP addresses, not names.');
            }
        }
    }
}
