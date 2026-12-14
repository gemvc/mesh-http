<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Destination\DestinationGuard;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use PHPUnit\Framework\TestCase;

/**
 * Real sockets. String comparisons of resolve entries live in {@see \Gemvc\Mesh\Http\Tests\Unit\DestinationSecurityTest}.
 */
final class AddressBindingQualificationTest extends TestCase
{
    public function testCanonicalIpv4ReachesOnlyThePinnedSocket(): void
    {
        $fixture = $this->listen('127.0.0.1');
        try {
            $instance = $this->instance('http://127.0.0.1:' . $fixture['port']);
            $policy = $this->policy($instance, ['127.0.0.1']);
            DestinationGuard::assertAllowed($instance, $policy);
            $pins = DestinationGuard::resolvePins($instance, $policy);
            self::assertSame([], $pins);
            $raw = (new CurlHttpTransport())->execute($this->request(
                DestinationGuard::requestUrl($instance, '/doc'),
                false,
                $policy->allowedPeerAddresses,
                $pins,
            ));
            self::assertSame(200, $raw->status);
            self::assertSame('OK', $raw->body);
        } finally {
            $seen = $this->finish($fixture);
        }

        self::assertSame(1, $seen['hits']);
        self::assertTrue($seen['workload']);
    }

    public function testCanonicalIpv6ReachesThePinnedSocket(): void
    {
        $fixture = $this->listen('::1');
        try {
            $instance = $this->instance('http://[::1]:' . $fixture['port']);
            $policy = $this->policy($instance, ['::1']);
            DestinationGuard::assertAllowed($instance, $policy);
            self::assertSame([], DestinationGuard::resolvePins($instance, $policy));
            $raw = (new CurlHttpTransport())->execute($this->request(
                DestinationGuard::requestUrl($instance, '/doc'),
                false,
                ['::1'],
                [],
            ));
            self::assertSame(200, $raw->status);
            self::assertSame('OK', $raw->body);
        } finally {
            $seen = $this->finish($fixture);
        }

        self::assertSame(1, $seen['hits']);
        self::assertMatchesRegularExpression('/\A\[::1\]:\d+\z/', $seen['peer']);
    }

    public function testHostnamePinBindsTheRequestToTheAuthorizedAddress(): void
    {
        $fixture = $this->listen('127.0.0.1');
        try {
            $instance = $this->instance('http://catalog.internal:' . $fixture['port']);
            $policy = $this->policy($instance, ['127.0.0.1']);
            $pins = DestinationGuard::resolvePins($instance, $policy);
            self::assertSame(['catalog.internal:' . $fixture['port'] . ':127.0.0.1'], $pins);
            $raw = (new CurlHttpTransport())->execute($this->request(
                DestinationGuard::requestUrl($instance, '/doc'),
                false,
                ['127.0.0.1'],
                $pins,
            ));
            self::assertSame(200, $raw->status);
            self::assertSame('OK', $raw->body);
        } finally {
            $seen = $this->finish($fixture);
        }

        self::assertSame(1, $seen['hits']);
        self::assertTrue($seen['workload']);
    }

    public function testNoncanonicalAddressDoesNotTransmitAWorkloadProof(): void
    {
        $fixture = $this->listen('127.0.0.1');
        try {
            foreach ([
                '127.1',
                '127.0.0.01',
                '0177.0.0.1',
                '2130706433',
                '0x7f000001',
                '0x7f.0.0.1',
                '0x7f.1',
                '0x.1',
                '127.0x0.0.1',
                '0x7f.0x0.0x0.0x1',
                '0x7f.0x.0.1',
                '0177.0x0.0.1',
                '0X7F.0.0.1',
                '127.0.0.0x1',
            ] as $host) {
                try {
                    DestinationGuard::validatedBase('http://' . $host . ':' . $fixture['port']);
                    self::fail('noncanonical host was accepted');
                } catch (TransportException $exception) {
                    self::assertSame('Destination host is not canonical.', $exception->getMessage());
                }
            }
        } finally {
            $seen = $this->finish($fixture);
        }

        self::assertSame(0, $seen['hits']);
        self::assertFalse($seen['workload']);
    }

    public function testUnlistedLiteralIsRejectedBeforeTransportExecution(): void
    {
        $fixture = $this->listen('127.0.0.1');
        try {
            $instance = $this->instance('http://10.1.2.3:' . $fixture['port']);
            $policy = $this->policy($instance, ['127.0.0.1']);
            try {
                DestinationGuard::assertAllowed($instance, $policy);
                self::fail('unlisted literal was accepted');
            } catch (TransportException $exception) {
                self::assertSame('Literal destination address is not in the local peer address list.', $exception->getMessage());
            }
        } finally {
            $seen = $this->finish($fixture);
        }

        self::assertSame(0, $seen['hits']);
        self::assertFalse($seen['workload']);
    }

    public function testHostnamePinDoesNotFallBackToAnUnlistedSocket(): void
    {
        $decoy = $this->listen('127.0.0.1');
        try {
            $instance = $this->instance('http://catalog.internal:' . $decoy['port']);
            $policy = $this->policy($instance, ['203.0.113.9']);
            $pins = DestinationGuard::resolvePins($instance, $policy);
            try {
                (new CurlHttpTransport())->execute($this->request(
                    DestinationGuard::requestUrl($instance, '/doc'),
                    false,
                    ['203.0.113.9'],
                    $pins,
                ));
                self::fail('unlisted address accepted the request');
            } catch (TransportException $exception) {
                self::assertStringNotContainsString('workload-proof', $exception->getMessage());
            }
        } finally {
            $seen = $this->finish($decoy);
        }

        self::assertSame(0, $seen['hits']);
        self::assertFalse($seen['workload']);
    }

    public function testUnreachableIpv4PinFallsThroughToTheReachablePin(): void
    {
        $this->assertHostnameReachesAuthorizedAddress('127.0.0.1', ['203.0.113.9', '127.0.0.1']);
    }

    public function testReachableIpv4PinStillConnectsWhenAnUnreachablePinFollows(): void
    {
        $this->assertHostnameReachesAuthorizedAddress('127.0.0.1', ['127.0.0.1', '203.0.113.9']);
    }

    public function testUnreachableIpv6PinFallsThroughToTheReachablePin(): void
    {
        $this->assertHostnameReachesAuthorizedAddress('::1', ['2001:db8::1', '::1']);
    }

    public function testReachableIpv6PinStillConnectsWhenAnUnreachablePinFollows(): void
    {
        $this->assertHostnameReachesAuthorizedAddress('::1', ['::1', '2001:db8::1']);
    }

    public function testUnreachableIpv4PinFallsThroughToAnAuthorizedIpv6Pin(): void
    {
        $this->assertHostnameReachesAuthorizedAddress('::1', ['203.0.113.9', '::1']);
    }

    public function testAuthorizedIpv6PinStillConnectsWhenAnUnreachableIpv4PinFollows(): void
    {
        $this->assertHostnameReachesAuthorizedAddress('::1', ['::1', '203.0.113.9']);
    }

    /**
     * @param list<string> $pins
     */
    private function assertHostnameReachesAuthorizedAddress(string $bind, array $pins): void
    {
        $fixture = $this->listen($bind, 5);
        try {
            $instance = $this->instance('http://catalog.internal:' . $fixture['port']);
            $policy = $this->policy($instance, $pins);
            DestinationGuard::assertAllowed($instance, $policy);
            $resolve = DestinationGuard::resolvePins($instance, $policy);
            self::assertCount(1, $resolve);
            $raw = (new CurlHttpTransport())->execute($this->request(
                DestinationGuard::requestUrl($instance, '/doc'),
                false,
                $pins,
                $resolve,
            ));
            self::assertSame(200, $raw->status);
            self::assertSame('OK', $raw->body);
        } finally {
            $seen = $this->finish($fixture);
        }

        self::assertSame(1, $seen['hits']);
        self::assertTrue($seen['workload']);
        if ($bind === '::1') {
            self::assertMatchesRegularExpression('/\A\[::1\]:\d+\z/', $seen['peer']);
        } else {
            self::assertMatchesRegularExpression('/\A127\.0\.0\.1:\d+\z/', $seen['peer']);
        }
    }

    /**
     * @param list<string> $pins
     */
    private function policy(InstanceRecord $instance, array $pins): TransportPolicy
    {
        return new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true, null, $pins);
    }

    private function instance(string $baseUrl): InstanceRecord
    {
        return new InstanceRecord(
            new ServiceId('catalog'),
            new InstanceId('catalog-1'),
            new Revision(1),
            $baseUrl,
            UtcTimestamp::parse('2026-12-14T12:00:00Z'),
        );
    }

    /**
     * @param list<string> $addresses
     * @param list<string> $resolve
     */
    private function request(string $url, bool $https, array $addresses, array $resolve): OutboundHttpRequest
    {
        return new OutboundHttpRequest(
            'GET',
            $url,
            [[MeshHttpHeaders::WORKLOAD_TOKEN, 'workload-proof']],
            '',
            3.0,
            $https,
            null,
            $addresses,
            $resolve,
        );
    }

    /**
     * @return array{port: int, result: string, pid: int, calls: int}
     */
    private function listen(string $bind, int $acceptSeconds = 2): array
    {
        $result = sys_get_temp_dir() . '/mesh-http-addr-' . bin2hex(random_bytes(8)) . '.json';
        $socket = stream_socket_server('tcp://[' . $bind . ']:0', $errno, $errstr);
        if ($bind === '127.0.0.1') {
            if (is_resource($socket)) {
                fclose($socket);
            }
            $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        }
        if ($socket === false) {
            self::fail(is_string($errstr) && $errstr !== '' ? $errstr : 'socket did not bind');
        }
        $name = stream_socket_get_name($socket, false);
        if (!is_string($name) || preg_match('/:(\d+)$/', $name, $matches) !== 1) {
            fclose($socket);
            self::fail('socket did not bind');
        }
        $port = (int) $matches[1];
        $pid = pcntl_fork();
        if ($pid === -1) {
            fclose($socket);
            self::fail('socket process did not start');
        }
        if ($pid === 0) {
            $hits = 0;
            $workload = false;
            $peer = '';
            $client = @stream_socket_accept($socket, $acceptSeconds);
            if (is_resource($client)) {
                $hits = 1;
                $peerName = stream_socket_get_name($client, true);
                $peer = is_string($peerName) ? $peerName : '';
                $raw = '';
                while (!str_contains($raw, "\r\n\r\n") && strlen($raw) < 8192) {
                    $chunk = fread($client, 1024);
                    if ($chunk === false || $chunk === '') {
                        break;
                    }
                    $raw .= $chunk;
                }
                $workload = stripos($raw, MeshHttpHeaders::WORKLOAD_TOKEN . ': workload-proof') !== false;
                fwrite($client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                fclose($client);
            }
            fclose($socket);
            file_put_contents($result, json_encode(['hits' => $hits, 'workload' => $workload, 'peer' => $peer], JSON_THROW_ON_ERROR));
            exit(0);
        }
        fclose($socket);

        return ['port' => $port, 'result' => $result, 'pid' => $pid, 'calls' => 0];
    }

    /**
     * @param array{port: int, result: string, pid: int, calls: int} $fixture
     * @return array{hits: int, workload: bool, peer: string}
     */
    private function finish(array $fixture): array
    {
        $status = 0;
        pcntl_waitpid($fixture['pid'], $status);
        $raw = is_file($fixture['result']) ? file_get_contents($fixture['result']) : false;
        if (is_file($fixture['result'])) {
            unlink($fixture['result']);
        }
        if (!is_string($raw)) {
            self::fail('address fixture wrote no result');
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !is_int($decoded['hits'] ?? null) || !is_bool($decoded['workload'] ?? null) || !is_string($decoded['peer'] ?? null)) {
            self::fail('address fixture result is incomplete');
        }

        return ['hits' => $decoded['hits'], 'workload' => $decoded['workload'], 'peer' => $decoded['peer']];
    }
}
