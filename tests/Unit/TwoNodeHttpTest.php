<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Manifest\HttpEndpoint;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Manifest\OperationRef;
use Gemvc\Mesh\Contracts\Manifest\ServiceDefinition;
use Gemvc\Mesh\Contracts\Manifest\TransportKind;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;
use Gemvc\Mesh\Contracts\Security\AuthorizationPolicy;
use Gemvc\Mesh\Contracts\Security\AuthRequirement;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Inbound\HttpInboundAuthenticator;
use Gemvc\Mesh\Http\Inbound\HttpResponseAuthenticator;
use Gemvc\Mesh\Http\Invoke\DestinationMembershipIndex;
use Gemvc\Mesh\Http\Invoke\DestinationTrust;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Invoke\HttpSynchronousInvoker;
use Gemvc\Mesh\Http\Routing\FirstReadyInstanceSelector;
use Gemvc\Mesh\Http\Routing\StaticPeer;
use Gemvc\Mesh\Http\Routing\StaticServiceCatalog;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Tests\Support\FixedClock;
use Gemvc\Mesh\Http\Tests\Support\GrantAuthorizer;
use Gemvc\Mesh\Http\Tests\Support\LoopbackTransport;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator;
use PHPUnit\Framework\TestCase;

final class TwoNodeHttpTest extends TestCase
{
    public function testAuthenticatedRoundTripPreservesBinaryBytesAndErrorStatus(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $authority = RsaKeyPair::generate();
        $ledgerKeys = RsaKeyPair::generate();
        $paymentKeys = RsaKeyPair::generate();
        $issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), $authority->publicPem());
        $directory = new InMemoryMembershipDirectory($issuer);
        $revocations = new AbsentRevocation();
        $enrollment = new Rs256Enrollment(
            $authority->privateKey(),
            $issuer,
            new GrantAuthorizer(),
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $directory,
            $revocations,
            $clock,
            3600,
        );
        $network = new NetworkId('acme');
        $ledgerId = new ServiceId('ledger');
        $paymentId = new ServiceId('payment');
        $ledgerInstance = new InstanceId('ledger-1');
        $paymentInstance = new InstanceId('payment-1');
        $ledgerMembership = $this->enroll($enrollment, $network, $ledgerId, $ledgerInstance, $ledgerKeys);
        $paymentMembership = $this->enroll($enrollment, $network, $paymentId, $paymentInstance, $paymentKeys);
        $definition = $this->paymentDefinition($network, $paymentId, $issuer, $clock);
        $instance = new InstanceRecord(
            $paymentId,
            $paymentInstance,
            new Revision(1),
            'http://payment:8080',
            UtcTimestamp::parse('2026-12-31T00:00:00Z'),
        );
        $catalog = new StaticServiceCatalog();
        $catalog->add(new StaticPeer(
            $definition,
            $instance,
            new TransportPolicy($paymentId, $paymentInstance, $instance->baseUrl, true),
        ));
        $resolver = new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), $network);
        $audience = 'mesh://acme/payment';
        $inboundAuth = new HttpInboundAuthenticator(
            new Rs256WorkloadAuthenticator($directory, $issuer, $revocations, new InMemoryReplayGuard()),
            new WorkloadPermissionEvaluator(),
            $definition,
            $network,
            $paymentId,
            $audience,
            $clock,
        );
        $paymentLocal = new LocalWorkload(
            $paymentMembership->credential,
            $paymentKeys->privateKey(),
            new Rs256Signer($paymentMembership->credential->publicKeyId, $paymentKeys->privateKey()),
            'pay-1',
            'mesh://acme',
        );
        $transport = new LoopbackTransport(
            $inboundAuth,
            new HttpResponseAuthenticator($paymentLocal),
            "\x00\xFF\xFE",
            'application/octet-stream',
            422,
        );
        $ledgerLocal = new LocalWorkload(
            $ledgerMembership->credential,
            $ledgerKeys->privateKey(),
            new Rs256Signer($ledgerMembership->credential->publicKeyId, $ledgerKeys->privateKey()),
            'pay-1',
            'mesh://acme',
        );
        $index = new DestinationMembershipIndex();
        $index->remember($ledgerMembership->credential);
        $index->remember($paymentMembership->credential);
        $invoker = new HttpSynchronousInvoker(
            $resolver,
            $transport,
            $ledgerLocal,
            $clock,
            new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $revocations, $issuer),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            $network,
            new DestinationTrust($directory, $revocations, $issuer, $index),
            $catalog,
        );
        $response = $invoker->invoke(new InvocationRequest(
            new LogicalRoute($paymentId, 'Invoice', 'pay', HttpMethod::Post),
            new HeaderMap([]),
            ['order' => '1'],
            new ApplicationPayload("\x00\x01", 'application/octet-stream'),
            5.0,
            null,
            null,
        ));
        self::assertSame(422, $response->status);
        self::assertSame("\x00\xFF\xFE", $response->payload->bytes);
        self::assertSame('application/octet-stream', $response->payload->mediaType);
        self::assertTrue($response->isDownstreamError());
    }

    public function testMissingWorkloadProofIsRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $authority = RsaKeyPair::generate();
        $issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), $authority->publicPem());
        $directory = new InMemoryMembershipDirectory($issuer);
        $network = new NetworkId('acme');
        $paymentId = new ServiceId('payment');
        $definition = $this->paymentDefinition($network, $paymentId, $issuer, $clock);
        $inbound = new HttpInboundAuthenticator(
            new Rs256WorkloadAuthenticator($directory, $issuer, new AbsentRevocation(), new InMemoryReplayGuard()),
            new WorkloadPermissionEvaluator(),
            $definition,
            $network,
            $paymentId,
            'mesh://acme/payment',
            $clock,
        );
        $this->expectException(\Gemvc\Mesh\Contracts\Exception\AuthenticationFailed::class);
        $inbound->authenticate(new \Gemvc\Mesh\Http\Inbound\ReceivedHttpRequest(
            'POST',
            '/pay',
            [],
            [['Content-Type', 'application/octet-stream']],
            'x',
        ));
    }

    private function enroll(
        Rs256Enrollment $enrollment,
        NetworkId $network,
        ServiceId $service,
        InstanceId $instance,
        RsaKeyPair $node,
    ): \Gemvc\Mesh\Contracts\Identity\EnrollmentResult {
        $keyId = MemberKeyId::fromPublicPem($node->publicPem());
        $challenge = $enrollment->issueChallenge($network, $service, $instance, $keyId);

        return $enrollment->enroll(
            new EnrollmentRequest($network, $service, $instance, $keyId, new PublicMaterial($node->publicPem()), $challenge),
            (new Rs256Signer($keyId, $node->privateKey()))->sign($challenge, $keyId),
        );
    }

    private function paymentDefinition(
        NetworkId $network,
        ServiceId $paymentId,
        TrustAnchor $issuer,
        FixedClock $clock,
    ): ServiceDefinition {
        $now = $clock->now();
        $later = UtcTimestamp::parse(
            $now->instant->setTimestamp($now->instant->getTimestamp() + 86400)->format('Y-m-d\TH:i:s\Z')
        );

        return new ServiceDefinition(
            2,
            $network,
            $paymentId,
            'pay-1',
            new Revision(1),
            $now,
            $later,
            [TransportKind::Http],
            [
                new HttpEndpoint(
                    new OperationRef(
                        'Invoice',
                        'pay',
                        new AuthorizationPolicy(AuthRequirement::Workload, ['invoice.pay']),
                        true,
                    ),
                    HttpMethod::Post,
                    '/pay',
                ),
            ],
            [],
            [],
            [$issuer],
        );
    }
}
