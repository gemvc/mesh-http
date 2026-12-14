<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Transport;

use Gemvc\Mesh\Contracts\Exception\TransportException;

/**
 * @phpstan-type HeaderList list<array{0: string, 1: string}>
 */
final readonly class OutboundHttpRequest
{
    /** Largest response body this transport will accept. Callers may set a lower limit. */
    public const MAX_RESPONSE_BYTES = 5242880;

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
        public int $maxResponseBytes = self::MAX_RESPONSE_BYTES,
    ) {
        if ($maxResponseBytes < 1 || $maxResponseBytes > self::MAX_RESPONSE_BYTES) {
            throw new TransportException(
                'HTTP response limit must be 1 to ' . self::MAX_RESPONSE_BYTES . ' bytes.',
            );
        }
    }
}
