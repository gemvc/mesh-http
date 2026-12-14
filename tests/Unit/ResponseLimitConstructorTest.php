<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use PHPUnit\Framework\TestCase;

final class ResponseLimitConstructorTest extends TestCase
{
    public function testPositionalCallsKeepTheFiveMebibyteDefault(): void
    {
        $request = new OutboundHttpRequest('GET', 'https://catalog.internal/ready', [], '', 5.0, true);

        self::assertSame(5242880, $request->maxResponseBytes);
        self::assertSame(OutboundHttpRequest::MAX_RESPONSE_BYTES, CurlHttpTransport::MAX_RESPONSE_BYTES);
    }

    public function testNamedCallsKeepTheDefaultAndAcceptALowerLimit(): void
    {
        $default = new OutboundHttpRequest(
            method: 'POST',
            url: 'https://catalog.internal/ready',
            headers: [],
            body: '',
            deadlineSeconds: 5.0,
            https: true,
        );
        $custom = new OutboundHttpRequest(
            method: 'GET',
            url: 'https://catalog.internal/docs/openapi.json',
            headers: [],
            body: '',
            deadlineSeconds: 5.0,
            https: true,
            maxResponseBytes: 1048576,
        );

        self::assertSame(5242880, $default->maxResponseBytes);
        self::assertSame(1048576, $custom->maxResponseBytes);
    }

    public function testInclusiveBoundsAreAccepted(): void
    {
        $minimum = new OutboundHttpRequest('GET', 'https://catalog.internal/ready', [], '', 1.0, true, null, [], [], 1);
        $maximum = new OutboundHttpRequest('GET', 'https://catalog.internal/ready', [], '', 1.0, true, null, [], [], 5242880);

        self::assertSame(1, $minimum->maxResponseBytes);
        self::assertSame(5242880, $maximum->maxResponseBytes);
    }

    public function testZeroNegativeAndExcessiveLimitsFailBeforeARequest(): void
    {
        $rejected = 0;
        foreach ([0, -1, 5242881] as $limit) {
            try {
                new OutboundHttpRequest('GET', 'http://127.0.0.1:9/ready', [], '', 1.0, false, null, [], [], $limit);
                self::fail('limit ' . $limit . ' was accepted');
            } catch (TransportException $exception) {
                self::assertSame(
                    'HTTP response limit must be 1 to 5242880 bytes.',
                    $exception->getMessage(),
                );
                $rejected++;
            }
        }
        self::assertSame(3, $rejected);
    }
}
