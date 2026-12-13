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
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Identity\Clock\SystemClock;
use PHPUnit\Framework\TestCase;

/**
 * @phpstan-import-type FixtureArray from TwoNodeHttpFixture
 */
final class TwoNodeSocketHttpTest extends TestCase
{
    public function testBidirectionalAuthenticatedHttpOverRealSockets(): void
    {
        $root = sys_get_temp_dir() . '/mesh-http-' . bin2hex(random_bytes(8));
        if (!mkdir($root, 0700) && !is_dir($root)) {
            self::fail('Could not create an isolated key directory.');
        }
        $fixturePath = $root . '/fixture.json';
        $ledgerLog = $root . '/ledger.log';
        $paymentLog = $root . '/payment.log';
        $ledger = null;
        $payment = null;
        try {
            $fixture = TwoNodeHttpFixture::enroll();
            TwoNodeHttpFixture::write($fixturePath, $fixture);
            $ledgerPort = TwoNodeHttpProcess::allocatePort();
            $paymentPort = TwoNodeHttpProcess::allocatePort();
            $ledgerUrl = 'http://127.0.0.1:' . $ledgerPort;
            $paymentUrl = 'http://127.0.0.1:' . $paymentPort;
            $ledger = TwoNodeHttpProcess::start(TwoNodeHttpFixture::LEDGER, $fixturePath, $ledgerPort, $ledgerLog);
            $payment = TwoNodeHttpProcess::start(TwoNodeHttpFixture::PAYMENT, $fixturePath, $paymentPort, $paymentLog);
            try {
                TwoNodeHttpProcess::waitUntilReady($ledgerPort);
                TwoNodeHttpProcess::waitUntilReady($paymentPort);
            } catch (\RuntimeException $exception) {
                self::fail(
                    $exception->getMessage()
                    . "\nledger: " . ($ledger->log())
                    . "\npayment: " . ($payment->log())
                );
            }

            $ledgerInvoker = $this->invoker($fixture, TwoNodeHttpFixture::LEDGER, TwoNodeHttpFixture::PAYMENT, $paymentUrl);
            $paymentInvoker = $this->invoker($fixture, TwoNodeHttpFixture::PAYMENT, TwoNodeHttpFixture::LEDGER, $ledgerUrl);

            try {
            $error = $ledgerInvoker->invoke(new InvocationRequest(
                new LogicalRoute(new ServiceId(TwoNodeHttpFixture::PAYMENT), 'Invoice', 'pay', HttpMethod::Post),
                new HeaderMap([]),
                ['order' => '1'],
                new ApplicationPayload("\x00\x01", 'application/octet-stream'),
                8.0,
                null,
                null,
            ));
            self::assertSame(422, $error->status);
            self::assertSame("\x00\xFF\xFE", $error->payload->bytes);
            self::assertSame('application/octet-stream', $error->payload->mediaType);
            self::assertTrue($error->isDownstreamError());

            $echoBytes = "\x00\xFF binary-echo";
            $echo = $paymentInvoker->invoke(new InvocationRequest(
                new LogicalRoute(new ServiceId(TwoNodeHttpFixture::LEDGER), 'Ledger', 'echo', HttpMethod::Post),
                new HeaderMap([]),
                ['trace' => 'downstream'],
                new ApplicationPayload($echoBytes, 'application/octet-stream'),
                8.0,
                null,
                null,
            ));
            self::assertSame(200, $echo->status);
            self::assertSame($echoBytes, $echo->payload->bytes);
            self::assertFalse($echo->isDownstreamError());
            } catch (\Throwable $exception) {
                self::fail(
                    $exception->getMessage()
                    . "\nledger: " . $ledger->log()
                    . "\npayment: " . $payment->log()
                );
            }
        } finally {
            $ledger?->stop();
            $payment?->stop();
            $this->wipe($root);
        }
    }

    /**
     * @param FixtureArray $fixture
     */
    private function invoker(array $fixture, string $caller, string $destination, string $destinationUrl): HttpSynchronousInvoker
    {
        $clock = new SystemClock();
        $issuer = TwoNodeHttpFixture::issuer($fixture);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $definition = TwoNodeHttpFixture::definition($fixture, $destination);
        $destRecord = $destination === TwoNodeHttpFixture::PAYMENT
            ? $fixture['nodes'][TwoNodeHttpFixture::PAYMENT]
            : $fixture['nodes'][TwoNodeHttpFixture::LEDGER];
        $instance = new InstanceRecord(
            new ServiceId($destRecord['service_id']),
            new InstanceId($destRecord['instance_id']),
            new Revision(1),
            $destinationUrl,
            UtcTimestamp::parse(
                $clock->now()->instant->setTimestamp($clock->now()->instant->getTimestamp() + 86400)->format('Y-m-d\TH:i:s\Z')
            ),
        );
        $catalog = new StaticServiceCatalog();
        $catalog->add(new StaticPeer(
            $definition,
            $instance,
            new TransportPolicy($instance->serviceId, $instance->instanceId, $destinationUrl, true),
        ));
        $network = new NetworkId($fixture['network_id']);

        $revocations = new AbsentRevocation();

        return new HttpSynchronousInvoker(
            new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), $network),
            new CurlHttpTransport(),
            TwoNodeHttpFixture::localWorkload($fixture, $caller),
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
        $files = glob($root . '/*') ?: [];
        foreach ($files as $file) {
            if (!is_file($file)) {
                continue;
            }
            $size = filesize($file);
            if (is_int($size) && $size > 0) {
                file_put_contents($file, str_repeat("\0", $size));
            }
            unlink($file);
        }
        if (is_dir($root)) {
            rmdir($root);
        }
    }
}
