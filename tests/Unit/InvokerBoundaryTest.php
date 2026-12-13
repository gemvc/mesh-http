<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Registry\ServiceView;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Inbound\HttpResponseAuthenticator;
use Gemvc\Mesh\Http\Invoke\DestinationTrust;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Invoke\HttpSynchronousInvoker;
use Gemvc\Mesh\Http\Routing\FirstReadyInstanceSelector;
use Gemvc\Mesh\Http\Routing\StaticPeer;
use Gemvc\Mesh\Http\Routing\StaticServiceCatalog;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Http\Tests\Integration\TwoNodeHttpFixture;
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Tests\Support\FixedClock;
use Gemvc\Mesh\Http\Tests\Support\FixedMembershipLookup;
use Gemvc\Mesh\Http\Tests\Support\ForbiddenTransport;
use Gemvc\Mesh\Http\Tests\Support\LoopbackTransport;
use Gemvc\Mesh\Http\Tests\Support\MapDestinationPolicies;
use Gemvc\Mesh\Http\Tests\Support\RecordingTransport;
use Gemvc\Mesh\Http\Tests\Support\ScriptedRevocation;
use Gemvc\Mesh\Http\Tests\Support\ViewBackedResolver;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use PHPUnit\Framework\TestCase;

/**
 * @phpstan-import-type FixtureArray from TwoNodeHttpFixture
 */
final class InvokerBoundaryTest extends TestCase
{
    public function testStaticRoutingRoundTripStillAuthenticates(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $response = $this->staticInvoker($clock, new AbsentRevocation())->invoke($this->request());
        self::assertSame(200, $response->status);
        self::assertSame('ok', $response->payload->bytes);
    }

    public function testRegistryBackedResolverUsesPublishedServiceResolver(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $instance = $this->paymentInstance($fixture, 'http://payment:8080', $clock);
        $view = new ServiceView($definition, [$instance]);
        $policies = new MapDestinationPolicies();
        $policies->add(new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true));
        $recording = new RecordingTransport($this->loopback($fixture, $clock, $revocations));
        $invoker = new HttpSynchronousInvoker(
            new ViewBackedResolver($view, new FirstReadyInstanceSelector(), new NetworkId($fixture['network_id'])),
            $recording,
            TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER),
            $clock,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, TwoNodeHttpFixture::issuer($fixture)),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            new NetworkId($fixture['network_id']),
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
            $policies,
        );
        $response = $invoker->invoke($this->request());
        self::assertSame(200, $response->status);
        self::assertNotNull($recording->last);
    }

    public function testMissingDestinationPolicyDoesNotCallTransport(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $instance = $this->paymentInstance($fixture, 'http://payment:8080', $clock);
        $recording = new RecordingTransport(new ForbiddenTransport());
        $invoker = new HttpSynchronousInvoker(
            new ViewBackedResolver(new ServiceView($definition, [$instance]), new FirstReadyInstanceSelector(), new NetworkId($fixture['network_id'])),
            $recording,
            TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER),
            $clock,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, TwoNodeHttpFixture::issuer($fixture)),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            new NetworkId($fixture['network_id']),
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
            new MapDestinationPolicies(),
        );
        $this->expectException(TransportException::class);
        try {
            $invoker->invoke($this->request());
        } finally {
            self::assertNull($recording->last);
        }
    }

    public function testUnauthorizedDestinationPolicyDoesNotCallTransport(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $instance = $this->paymentInstance($fixture, 'http://payment:8080', $clock);
        $policies = new MapDestinationPolicies();
        $policies->add(new TransportPolicy($instance->serviceId, $instance->instanceId, 'http://other:8080', true));
        $recording = new RecordingTransport(new ForbiddenTransport());
        $invoker = new HttpSynchronousInvoker(
            new ViewBackedResolver(new ServiceView($definition, [$instance]), new FirstReadyInstanceSelector(), new NetworkId($fixture['network_id'])),
            $recording,
            TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER),
            $clock,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, TwoNodeHttpFixture::issuer($fixture)),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            new NetworkId($fixture['network_id']),
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
            $policies,
        );
        $this->expectException(TransportException::class);
        try {
            $invoker->invoke($this->request());
        } finally {
            self::assertNull($recording->last);
        }
    }

    public function testMultipleServiceInstancesSelectAReadyPeer(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $first = $this->paymentInstance($fixture, 'http://payment:8080', $clock);
        $second = new InstanceRecord(
            $first->serviceId,
            new InstanceId('payment-2'),
            new Revision(1),
            'http://payment-b:8080',
            $first->notAfter,
        );
        $catalog = new StaticServiceCatalog();
        $catalog->add(new StaticPeer($definition, $first, new TransportPolicy($first->serviceId, $first->instanceId, $first->baseUrl, true)));
        $catalog->add(new StaticPeer($definition, $second, new TransportPolicy($second->serviceId, $second->instanceId, $second->baseUrl, true)));
        $recording = new RecordingTransport($this->loopback($fixture, $clock, $revocations));
        $invoker = $this->invoker($fixture, $clock, $revocations, $catalog, $recording, TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations));
        $response = $invoker->invoke($this->request());
        self::assertSame(200, $response->status);
        self::assertNotNull($recording->last);
        self::assertStringContainsString('http://payment:8080', $recording->last->url);
    }

    public function testExpiredDestinationMembershipIsRejectedBeforeTransmission(): void
    {
        $enrollAt = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($enrollAt);
        $invokeAt = new FixedClock(UtcTimestamp::parse('2026-06-01T02:00:00Z'));
        $this->assertTransportUntouched($fixture, $invokeAt, new AbsentRevocation(), AuthenticationFailed::class);
    }

    public function testRevokedDestinationMembershipIsRejectedBeforeTransmission(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $revocations = new ScriptedRevocation();
        $revocations->kind = RevocationObservationKind::Effective;
        $this->assertTransportUntouched(TwoNodeHttpFixture::enroll($clock), $clock, $revocations, AuthenticationFailed::class);
    }

    public function testStaleRevocationObservationIsRejectedBeforeTransmission(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $revocations = new ScriptedRevocation();
        $revocations->kind = RevocationObservationKind::Stale;
        $this->assertTransportUntouched(TwoNodeHttpFixture::enroll($clock), $clock, $revocations, AuthenticationFailed::class);
    }

    public function testUnavailableMembershipInformationIsRejectedBeforeTransmission(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $catalog = $this->catalog($fixture, $clock, $definition);
        $recording = new RecordingTransport(new ForbiddenTransport());
        $invoker = $this->invoker(
            $fixture,
            $clock,
            $revocations,
            $catalog,
            $recording,
            new DestinationTrust($directory, $revocations, TwoNodeHttpFixture::issuer($fixture), new FixedMembershipLookup(null)),
        );
        $this->expectException(AuthenticationFailed::class);
        try {
            $invoker->invoke($this->request());
        } finally {
            self::assertNull($recording->last);
        }
    }

    public function testSelectedInstanceMustMatchAuthorizedIdentity(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $catalog = $this->catalog($fixture, $clock, $definition);
        $ledger = CanonicalMembership::decode($fixture['nodes'][TwoNodeHttpFixture::LEDGER]['membership_json']);
        $recording = new RecordingTransport(new ForbiddenTransport());
        $invoker = $this->invoker(
            $fixture,
            $clock,
            $revocations,
            $catalog,
            $recording,
            new DestinationTrust($directory, $revocations, TwoNodeHttpFixture::issuer($fixture), new FixedMembershipLookup($ledger->credentialId)),
        );
        $this->expectException(AuthenticationFailed::class);
        try {
            $invoker->invoke($this->request());
        } finally {
            self::assertNull($recording->last);
        }
    }

    public function testStillValidCachedViewDoesNotBypassExpiredMembership(): void
    {
        $enrollAt = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($enrollAt);
        $invokeAt = new FixedClock(UtcTimestamp::parse('2026-06-01T02:00:00Z'));
        $directory = TwoNodeHttpFixture::directory($fixture);
        $revocations = new AbsentRevocation();
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $enrollAt);
        $instance = $this->paymentInstance($fixture, 'http://payment:8080', $enrollAt);
        $policies = new MapDestinationPolicies();
        $policies->add(new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true));
        $recording = new RecordingTransport(new ForbiddenTransport());
        $invoker = new HttpSynchronousInvoker(
            new ViewBackedResolver(new ServiceView($definition, [$instance]), new FirstReadyInstanceSelector(), new NetworkId($fixture['network_id'])),
            $recording,
            TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER),
            $invokeAt,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, TwoNodeHttpFixture::issuer($fixture)),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            new NetworkId($fixture['network_id']),
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
            $policies,
        );
        $this->expectException(AuthenticationFailed::class);
        try {
            $invoker->invoke($this->request());
        } finally {
            self::assertNull($recording->last);
        }
    }

    /**
     * @param FixtureArray $fixture
     * @param class-string<\Throwable> $expected
     */
    private function assertTransportUntouched(
        array $fixture,
        FixedClock $clock,
        NetworkRevocationSource $revocations,
        string $expected,
    ): void {
        $directory = TwoNodeHttpFixture::directory($fixture);
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $catalog = $this->catalog($fixture, $clock, $definition);
        $recording = new RecordingTransport(new ForbiddenTransport());
        $invoker = $this->invoker(
            $fixture,
            $clock,
            $revocations,
            $catalog,
            $recording,
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
        );
        $this->expectException($expected);
        try {
            $invoker->invoke($this->request());
        } finally {
            self::assertNull($recording->last);
        }
    }

    private function staticInvoker(FixedClock $clock, NetworkRevocationSource $revocations): HttpSynchronousInvoker
    {
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $directory = TwoNodeHttpFixture::directory($fixture);
        $definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::PAYMENT, $clock);
        $catalog = $this->catalog($fixture, $clock, $definition);

        return $this->invoker(
            $fixture,
            $clock,
            $revocations,
            $catalog,
            $this->loopback($fixture, $clock, $revocations),
            TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
        );
    }

    /**
     * @param FixtureArray $fixture
     */
    private function invoker(
        array $fixture,
        FixedClock $clock,
        NetworkRevocationSource $revocations,
        StaticServiceCatalog $catalog,
        \Gemvc\Mesh\Http\Transport\HttpRoundTrip $transport,
        DestinationTrust $trust,
    ): HttpSynchronousInvoker {
        $directory = TwoNodeHttpFixture::directory($fixture);

        return new HttpSynchronousInvoker(
            new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), new NetworkId($fixture['network_id'])),
            $transport,
            TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER),
            $clock,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, TwoNodeHttpFixture::issuer($fixture)),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            new NetworkId($fixture['network_id']),
            $trust,
            $catalog,
        );
    }

    /**
     * @param FixtureArray $fixture
     */
    private function catalog(array $fixture, FixedClock $clock, \Gemvc\Mesh\Contracts\Manifest\ServiceDefinition $definition): StaticServiceCatalog
    {
        $instance = $this->paymentInstance($fixture, 'http://payment:8080', $clock);
        $catalog = new StaticServiceCatalog();
        $catalog->add(new StaticPeer(
            $definition,
            $instance,
            new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true),
        ));

        return $catalog;
    }

    /**
     * @param FixtureArray $fixture
     */
    private function paymentInstance(array $fixture, string $url, FixedClock $clock): InstanceRecord
    {
        $dest = $fixture['nodes'][TwoNodeHttpFixture::PAYMENT];

        return new InstanceRecord(
            new ServiceId($dest['service_id']),
            new InstanceId($dest['instance_id']),
            new Revision(1),
            $url,
            UtcTimestamp::parse(
                $clock->now()->instant->setTimestamp($clock->now()->instant->getTimestamp() + 86400)->format('Y-m-d\TH:i:s\Z')
            ),
        );
    }

    /**
     * @param FixtureArray $fixture
     */
    private function loopback(
        array $fixture,
        FixedClock $clock,
        NetworkRevocationSource $revocations,
    ): LoopbackTransport {
        return new LoopbackTransport(
            TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, null, $revocations, $clock),
            new HttpResponseAuthenticator(TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::PAYMENT)),
            'ok',
            'text/plain',
            200,
        );
    }

    private function request(): InvocationRequest
    {
        return new InvocationRequest(
            new LogicalRoute(new ServiceId('payment'), 'Invoice', 'pay', HttpMethod::Post),
            new HeaderMap([]),
            [],
            new ApplicationPayload('x', 'text/plain'),
            5.0,
            null,
            null,
        );
    }
}
