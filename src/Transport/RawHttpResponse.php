<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Transport;

/**
 * @phpstan-type HeaderList list<array{0: string, 1: string}>
 */
final readonly class RawHttpResponse
{
    /**
     * @param HeaderList $headers
     */
    public function __construct(
        public int $status,
        public array $headers,
        public string $body,
    ) {
    }
}
