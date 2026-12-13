<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Inbound;

/**
 * Framework-independent HTTP request as actually received.
 *
 * @phpstan-type HeaderList list<array{0: string, 1: string}>
 */
final readonly class ReceivedHttpRequest
{
    /**
     * @param HeaderList $headers
     * @param array<string, string> $query
     */
    public function __construct(
        public string $method,
        public string $path,
        public array $query,
        public array $headers,
        public string $body,
        public ?InboundTransportContext $transport = null,
    ) {
    }
}
