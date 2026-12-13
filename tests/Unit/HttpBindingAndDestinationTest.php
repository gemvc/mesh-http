<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Delegation\DelegationBinding;
use Gemvc\Mesh\Contracts\Security\CanonicalBinding;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Destination\DestinationGuard;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use PHPUnit\Framework\TestCase;

final class HttpBindingAndDestinationTest extends TestCase
{
    public function testBindingIsVersion2AndCoversContentMetadata(): void
    {
        $payload = new ApplicationPayload("\x00\xFF", 'application/octet-stream', ['charset' => 'binary']);
        $binding = HttpRequestBinding::digest('POST', 'payment', '/pay', ['b' => '2', 'a' => '1'], $payload);
        CanonicalBinding::assertVersion2($binding);
        $other = HttpRequestBinding::digest('POST', 'payment', '/pay', ['a' => '1', 'b' => '2'], $payload);
        self::assertSame($binding, $other);
        self::assertSame(
            $binding,
            DelegationBinding::profileW(HttpRequestBinding::fields(
                'POST',
                'payment',
                '/pay',
                ['b' => '2', 'a' => '1'],
                $payload,
            )),
        );
        $tampered = HttpRequestBinding::digest(
            'POST',
            'payment',
            '/pay',
            ['a' => '1', 'b' => '2'],
            new ApplicationPayload("\x00\xFE", 'application/octet-stream', ['charset' => 'binary']),
        );
        self::assertNotSame($binding, $tampered);
        $this->expectException(InvalidContractException::class);
        CanonicalBinding::assertVersion2('v1|POST|payment|/pay|x|y');
    }

    public function testDotPathSegmentsAreRejected(): void
    {
        $this->expectException(InvalidContractException::class);
        HttpRequestBinding::digest('POST', 'payment', '/pay/../x', [], new ApplicationPayload('a'));
    }

    public function testPlainHttpRequiresExplicitAuthorization(): void
    {
        $instance = new InstanceRecord(
            new ServiceId('payment'),
            new InstanceId('payment-1'),
            new Revision(1),
            'http://payment:8080',
            UtcTimestamp::parse('2026-12-31T00:00:00Z'),
        );
        $policy = new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, false);
        $this->expectException(TransportException::class);
        DestinationGuard::assertAllowed($instance, $policy);
    }

    public function testUserinfoIsRejected(): void
    {
        $this->expectException(TransportException::class);
        DestinationGuard::validatedBase('https://user:pass@payment.example.com');
    }

    public function testAuthorizedPlainHttpBuildsTheRequestUrl(): void
    {
        $instance = new InstanceRecord(
            new ServiceId('payment'),
            new InstanceId('payment-1'),
            new Revision(1),
            'http://172.20.0.2:8080',
            UtcTimestamp::parse('2026-12-31T00:00:00Z'),
        );
        $policy = new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true);
        DestinationGuard::assertAllowed($instance, $policy);
        self::assertSame('http://172.20.0.2:8080/pay', DestinationGuard::requestUrl($instance, '/pay'));
    }
}
