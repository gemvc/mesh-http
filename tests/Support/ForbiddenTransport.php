<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;

final class ForbiddenTransport implements HttpRoundTrip
{
    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        throw new \RuntimeException('HTTP transport must not be called.');
    }
}
