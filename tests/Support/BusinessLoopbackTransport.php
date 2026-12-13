<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Http\Inbound\HttpInboundAuthenticator;
use Gemvc\Mesh\Http\Inbound\HttpResponseAuthenticator;
use Gemvc\Mesh\Http\Inbound\InboundTransportContext;
use Gemvc\Mesh\Http\Inbound\ReceivedHttpRequest;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;

final class BusinessLoopbackTransport implements HttpRoundTrip
{
    public int $businessExecutions = 0;

    public function __construct(
        private readonly HttpInboundAuthenticator $inbound,
        private readonly HttpResponseAuthenticator $responder,
        private readonly string $responseBody,
        private readonly string $responseMediaType = 'application/octet-stream',
        private readonly int $status = 200,
        private readonly ?InboundTransportContext $transport = null,
    ) {
    }

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        $parts = parse_url($request->url);
        $path = '/';
        $query = [];
        if (is_array($parts)) {
            $path = $parts['path'] ?? '/';
            if ($path === '') {
                $path = '/';
            }
            $queryString = $parts['query'] ?? '';
            if ($queryString !== '') {
                parse_str($queryString, $parsed);
                foreach ($parsed as $name => $value) {
                    if (is_string($name) && is_string($value)) {
                        $query[$name] = $value;
                    }
                }
            }
        }
        $call = $this->inbound->authenticate(new ReceivedHttpRequest(
            $request->method,
            $path,
            $query,
            $request->headers,
            $request->body,
            $this->transport,
        ));
        $this->businessExecutions++;
        $payload = new ApplicationPayload($this->responseBody, $this->responseMediaType);
        $headers = $this->responder->sign($call, $this->status, $payload, new HeaderMap([]));

        return new RawHttpResponse($this->status, $headers, $payload->bytes);
    }
}
