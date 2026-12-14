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
            ['payment.internal:8080:127.0.0.1,[::1]'],
            DestinationGuard::resolvePins($instance, $policy),
        );
    }

    public function testOneResolveEntryPreservesEveryAuthorizedAddress(): void
    {
        $cases = [
            [['127.0.0.1'], 'payment.internal:8080:127.0.0.1'],
            [['10.0.0.1', '10.0.0.2'], 'payment.internal:8080:10.0.0.1,10.0.0.2'],
            [['::1'], 'payment.internal:8080:[::1]'],
            [['::1', '2001:db8::2'], 'payment.internal:8080:[::1],[2001:db8::2]'],
            [['2001:db8::2', '::1'], 'payment.internal:8080:[2001:db8::2],[::1]'],
            [['127.0.0.1', '::1'], 'payment.internal:8080:127.0.0.1,[::1]'],
            [['::1', '127.0.0.1', '10.9.8.7'], 'payment.internal:8080:[::1],127.0.0.1,10.9.8.7'],
        ];
        foreach ($cases as [$pins, $expected]) {
            $instance = $this->instance('http://payment.internal:8080');
            $policy = new TransportPolicy(
                $instance->serviceId,
                $instance->instanceId,
                $instance->baseUrl,
                true,
                null,
                $pins,
            );
            $entries = DestinationGuard::resolvePins($instance, $policy);
            self::assertSame([$expected], $entries, $expected);
            self::assertCount(1, $entries);
        }
    }

    public function testLiteralDestinationsArePinnedWithoutCurlResolve(): void
    {
        $instance = $this->instance('http://10.0.0.9:8080');
        $policy = new TransportPolicy(
            $instance->serviceId,
            $instance->instanceId,
            $instance->baseUrl,
            true,
            null,
            ['10.0.0.9'],
        );
        DestinationGuard::assertAllowed($instance, $policy);
        self::assertSame([], DestinationGuard::resolvePins($instance, $policy));
        self::assertSame('http://10.0.0.9:8080/pay', DestinationGuard::requestUrl($instance, '/pay'));
    }

    public function testIpv6LiteralPinsCompareCanonicalTextAndDoNotUseCurlResolve(): void
    {
        $instance = $this->instance('http://[2001:db8::10]:8443');
        $policy = new TransportPolicy(
            $instance->serviceId,
            $instance->instanceId,
            $instance->baseUrl,
            true,
            null,
            ['2001:db8::10'],
        );
        DestinationGuard::assertAllowed($instance, $policy);
        self::assertSame([], DestinationGuard::resolvePins($instance, $policy));
        self::assertSame('http://[2001:db8::10]:8443/pay', DestinationGuard::requestUrl($instance, '/pay'));
    }

    public function testHostClassificationFollowsTheAddressAndHostnameGrammars(): void
    {
        foreach ([
            '0.0.0.0',
            '8.0.0.1',
            '10.0.0.9',
            '127.0.0.1',
            '172.20.0.2',
            '192.168.1.1',
            '255.255.255.255',
        ] as $host) {
            $base = DestinationGuard::validatedBase('http://' . $host . ':8080');
            self::assertSame('ipv4', $base['kind'], $host);
            self::assertSame($host, $base['host'], $host);
        }
        foreach (['::1', '2001:db8::1', '2001:db8::10'] as $host) {
            $base = DestinationGuard::validatedBase('http://[' . $host . ']:8080');
            self::assertSame('ipv6', $base['kind'], $host);
            self::assertSame($host, $base['host'], $host);
        }
        foreach ([
            'payment',
            'mesh-gateway',
            'web-1',
            's3',
            'app1',
            'a',
            'ab',
            'catalog.mesh.test',
            '0.catalog',
            '0xservice',
            '0x.payment',
            'localhost',
            'my-service',
        ] as $host) {
            $base = DestinationGuard::validatedBase('http://' . $host . ':8080');
            self::assertSame('name', $base['kind'], $host);
            self::assertSame($host, $base['host'], $host);
        }

        $components = ['0', '1', '127', '255', '256', '08', '0177', '2130706433', '0x', '0x0', '0x1', '0x7f', '0X7F'];
        $rejected = 0;
        foreach ([1, 2, 3, 4] as $width) {
            foreach ($this->componentHosts($components, $width) as $host) {
                if ($this->isCanonicalIpv4Text($host)) {
                    continue;
                }
                try {
                    DestinationGuard::validatedBase('http://' . $host . ':9');
                    self::fail($host);
                } catch (TransportException $exception) {
                    self::assertSame('Destination host is not canonical.', $exception->getMessage(), $host);
                }
                ++$rejected;
            }
        }
        foreach ($components as $component) {
            $host = '1.2.3.4.' . $component;
            try {
                DestinationGuard::validatedBase('http://' . $host . ':9');
                self::fail($host);
            } catch (TransportException $exception) {
                self::assertSame('Destination host is not canonical.', $exception->getMessage(), $host);
            }
            ++$rejected;
        }
        self::assertGreaterThan(1000, $rejected);

        $instance = $this->instance('http://0x7f.0.0.1:8080');
        $policy = new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true, null, ['127.0.0.1']);
        try {
            DestinationGuard::resolvePins($instance, $policy);
            self::fail('resolve entries were built for a mixed numeric host');
        } catch (TransportException $exception) {
            self::assertSame('Destination host is not canonical.', $exception->getMessage());
        }
    }

    public function testNoncanonicalNumericHostsAreRejectedBeforeAUrlIsBuilt(): void
    {
        foreach ([
            'http://127.1:8080',
            'http://127.0.1:8080',
            'http://127.0.0.01:8080',
            'http://0177.0.0.1:8080',
            'http://2130706433:8080',
            'http://0x7f000001:8080',
            'http://0x7f.0.0.1:8080',
            'http://0x7f.1:8080',
            'http://0x.1:8080',
            'http://127.0x0.0.1:8080',
            'http://0x7f.0x0.0x0.0x1:8080',
            'http://0x7f.0x.0.1:8080',
            'http://0177.0x0.0.1:8080',
            'http://0X7F.0.0.1:8080',
            'http://127.0.0.0x1:8080',
            'http://[::ffff:127.0.0.1]:8080',
            'http://[0:0:0:0:0:0:0:1]:8080',
            'http://[2001:DB8::1]:8080',
            'http://[fe80::1%25eth0]:8080',
        ] as $url) {
            try {
                DestinationGuard::validatedBase($url);
                self::fail($url);
            } catch (TransportException $exception) {
                self::assertSame('Destination host is not canonical.', $exception->getMessage());
            }
        }
    }

    public function testNoncanonicalPinsAreRejectedBeforeResolveEntriesAreBuilt(): void
    {
        $instance = $this->instance('http://payment.internal:8080');
        $policy = new TransportPolicy(
            $instance->serviceId,
            $instance->instanceId,
            $instance->baseUrl,
            true,
            null,
            ['0:0:0:0:0:0:0:1'],
        );
        $this->expectException(TransportException::class);
        $this->expectExceptionMessage('Destination peer address pin is not canonical.');
        DestinationGuard::assertAllowed($instance, $policy);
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

    /**
     * @param list<string> $components
     * @return list<string>
     */
    private function componentHosts(array $components, int $width): array
    {
        $hosts = [''];
        for ($position = 0; $position < $width; ++$position) {
            $next = [];
            foreach ($hosts as $prefix) {
                foreach ($components as $component) {
                    $next[] = $prefix === '' ? $component : $prefix . '.' . $component;
                }
            }
            $hosts = $next;
        }

        return $hosts;
    }

    private function isCanonicalIpv4Text(string $host): bool
    {
        if (preg_match('/\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\z/', $host) !== 1) {
            return false;
        }
        foreach (explode('.', $host) as $octet) {
            if ((int) $octet > 255) {
                return false;
            }
        }

        return true;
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
