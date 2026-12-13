<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Transport;

/**
 * @phpstan-type HeaderList list<array{0: string, 1: string}>
 */
final readonly class OutboundHttpRequest
{
    /**
     * @param HeaderList $headers
     * @param list<string> $allowedPeerAddresses
     * @param list<string> $resolvePins
     */
    public function __construct(
        public string $method,
        public string $url,
        public array $headers,
        public string $body,
        public float $deadlineSeconds,
        public bool $https,
        public ?string $tlsCaFile = null,
        public array $allowedPeerAddresses = [],
        public array $resolvePins = [],
    ) {
    }
}
