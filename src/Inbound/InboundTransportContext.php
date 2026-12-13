<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Inbound;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;

/**
 * Connection-derived transport facts. This object does not read X-Forwarded-Proto.
 *
 * `proxyTlsTerminated` is accepted only with `trustedProxy`. Those flags come from operator
 * configuration of the adjacent reverse proxy, not from caller headers.
 */
final readonly class InboundTransportContext
{
    public function __construct(
        public bool $tlsConnection,
        public bool $trustedProxy = false,
        public bool $proxyTlsTerminated = false,
    ) {
        if ($this->proxyTlsTerminated && !$this->trustedProxy) {
            throw new AuthenticationFailed('Proxy TLS termination requires an explicit trusted-proxy boundary.');
        }
    }

    public function https(): bool
    {
        return $this->tlsConnection || $this->proxyTlsTerminated;
    }
}
