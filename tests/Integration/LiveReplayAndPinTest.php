<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Invoke\HttpSynchronousInvoker;
use Gemvc\Mesh\Http\Routing\FirstReadyInstanceSelector;
use Gemvc\Mesh\Http\Routing\StaticPeer;
use Gemvc\Mesh\Http\Routing\StaticServiceCatalog;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Tests\Support\RecordingTransport;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Clock\SystemClock;
use PHPUnit\Framework\TestCase;

/**
 * @phpstan-import-type FixtureArray from TwoNodeHttpFixture
 */
final class LiveReplayAndPinTest extends TestCase
{
    public function testReplayIsRejectedAcrossSeparateLiveHttpRequests(): void
    {
        $root = sys_get_temp_dir() . '/mesh-http-replay-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $fixturePath = $root . '/fixture.json';
        $log = $root . '/node.log';
        $node = null;
        try {
            $fixture = TwoNodeHttpFixture::enroll();
            TwoNodeHttpFixture::write($fixturePath, $fixture);
            $port = TwoNodeHttpProcess::allocatePort();
            $url = 'http://127.0.0.1:' . $port;
            $node = TwoNodeHttpProcess::start(TwoNodeHttpFixture::PAYMENT, $fixturePath, $port, $log);
            TwoNodeHttpProcess::waitUntilReady($port);
            $recorder = new RecordingTransport(new CurlHttpTransport());
            $invoker = $this->invoker($fixture, $url, ['127.0.0.1'], $recorder);
            $request = new InvocationRequest(
                new LogicalRoute(new ServiceId(TwoNodeHttpFixture::PAYMENT), 'Invoice', 'pay', HttpMethod::Post),
                new HeaderMap([]),
                ['order' => '1'],
                new ApplicationPayload('x', 'text/plain'),
                8.0,
                null,
                null,
            );
            $first = $invoker->invoke($request);
            self::assertSame(422, $first->status);
            self::assertNotNull($recorder->last);
            $replay = (new CurlHttpTransport())->execute($recorder->last);
            self::assertSame(401, $replay->status);
        } finally {
            $node?->stop();
            $this->wipe($root);
        }
    }

    public function testPinnedPeerAddressConnectsThroughTheConfiguredIp(): void
    {
        $root = sys_get_temp_dir() . '/mesh-http-pin-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $port = TwoNodeHttpProcess::allocatePort();
        $process = TwoNodeHttpProcess::startRouter(__DIR__ . '/raw-http-server.php', $port, $root . '/s.log');
        try {
            TwoNodeHttpProcess::waitUntilReady($port);
            $raw = (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'http://payment.internal:' . $port . '/ready',
                [],
                '',
                5.0,
                false,
                null,
                ['127.0.0.1'],
                ['payment.internal:' . $port . ':127.0.0.1'],
            ));
            self::assertSame(200, $raw->status);
            self::assertSame('ok', $raw->body);
            $this->expectException(TransportException::class);
            (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'http://payment.internal:' . $port . '/ready',
                [],
                '',
                2.0,
                false,
                null,
                ['127.0.0.2'],
                ['payment.internal:' . $port . ':127.0.0.2'],
            ));
        } finally {
            $process->stop();
            $this->wipe($root);
        }
    }

    /**
     * @param FixtureArray $fixture
     * @param list<string> $pins
     */
    private function invoker(
        array $fixture,
        string $url,
        array $pins,
        ?HttpRoundTrip $transport = null,
    ): HttpSynchronousInvoker
    {
        $clock = new SystemClock();
        $issuer = TwoNodeHttpFixture::issuer($fixture);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT);
        $dest = $fixture['nodes'][TwoNodeHttpFixture::PAYMENT];
        $instance = new InstanceRecord(
            new ServiceId($dest['service_id']),
            new InstanceId($dest['instance_id']),
            new Revision(1),
            $url,
            UtcTimestamp::parse(
                $clock->now()->instant->setTimestamp($clock->now()->instant->getTimestamp() + 86400)->format('Y-m-d\TH:i:s\Z')
            ),
        );
        $catalog = new StaticServiceCatalog();
        $catalog->add(new StaticPeer(
            $definition,
            $instance,
            new TransportPolicy($instance->serviceId, $instance->instanceId, $url, true, null, $pins),
        ));
        $network = new NetworkId($fixture['network_id']);
        $revocations = new AbsentRevocation();

        return new HttpSynchronousInvoker(
            new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), $network),
            $transport ?? new CurlHttpTransport(),
            TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER),
            $clock,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, $issuer),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            $network,
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
            $catalog,
        );
    }

    private function wipe(string $root): void
    {
        foreach (glob($root . '/*') ?: [] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        if (is_dir($root)) {
            rmdir($root);
        }
    }
}
