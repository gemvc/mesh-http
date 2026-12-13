<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Transport;

interface HttpRoundTrip
{
    public function execute(OutboundHttpRequest $request): RawHttpResponse;
}
