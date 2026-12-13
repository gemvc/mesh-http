<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Destination\DestinationGuard;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use PHPUnit\Framework\TestCase;

final class DestinationSecurityTest extends TestCase
{
    public function testDockerServiceNameIsAValidPlainHttpOriginWhenAuthorized(): void
    {
        $instance = $this->instance('http://payment:8080');
        $policy = new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true);
        DestinationGuard::assertAllowed($instance, $policy);
        self::assertSame('http://payment:8080/pay', DestinationGuard::requestUrl($instance, '/pay'));
        self::assertSame([], DestinationGuard::resolvePins($instance, $policy));
    }

    public function testIpv6LiteralOriginIsCanonical(): void
    {
        $instance = $this->instance('http://[::1]:8080');
        $policy = new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true);
        DestinationGuard::assertAllowed($instance, $policy);
        self::assertSame('http://[::1]:8080/pay', DestinationGuard::requestUrl($instance, '/pay'));
    }

    public function testPeerAddressPinsForceCurlResolveWithoutTreatingIpAsIdentity(): void
    {
        $instance = $this->instance('http://payment.internal:8080');
        $policy = new TransportPolicy(
            $instance->serviceId,
            $instance->instanceId,
            $instance->baseUrl,
            true,
            null,
            ['127.0.0.1', '::1'],
        );
        DestinationGuard::assertAllowed($instance, $policy);
        self::assertSame(
            ['payment.internal:8080:127.0.0.1,::1'],
            DestinationGuard::resolvePins($instance, $policy),
        );
    }

    public function testLiteralIpOutsideThePinListIsRejected(): void
    {
        $instance = $this->instance('http://10.0.0.9:8080');
        $policy = new TransportPolicy(
            $instance->serviceId,
            $instance->instanceId,
            $instance->baseUrl,
            true,
            null,
            ['127.0.0.1'],
        );
        $this->expectException(TransportException::class);
        DestinationGuard::assertAllowed($instance, $policy);
    }

    public function testPeerPinsMustBeIpAddresses(): void
    {
        $this->expectException(TransportException::class);
        new TransportPolicy(
            new ServiceId('payment'),
            new InstanceId('payment-1'),
            'http://payment:8080',
            true,
            null,
            ['payment.internal'],
        );
    }

    public function testQueryAndFragmentAreRejected(): void
    {
        $this->expectException(TransportException::class);
        DestinationGuard::validatedBase('http://127.0.0.1:8080/?x=1');
    }

    private function instance(string $baseUrl): InstanceRecord
    {
        return new InstanceRecord(
            new ServiceId('payment'),
            new InstanceId('payment-1'),
            new Revision(1),
            $baseUrl,
            UtcTimestamp::parse('2026-12-31T00:00:00Z'),
        );
    }
}
