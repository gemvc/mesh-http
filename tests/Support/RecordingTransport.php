<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;

final class RecordingTransport implements HttpRoundTrip
{
    public ?OutboundHttpRequest $last = null;

    public function __construct(private readonly HttpRoundTrip $inner)
    {
    }

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        $this->last = $request;

        return $this->inner->execute($request);
    }
}
