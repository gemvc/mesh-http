<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Delegation\RolePermissionMap;
use Gemvc\Mesh\Contracts\Delegation\TenantRestriction;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\EnrollmentResult;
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
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Security\AuthorizationPolicy;
use Gemvc\Mesh\Contracts\Security\AuthRequirement;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Authorization\MeshCallPermissionEvaluator;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Delegation\InboundDelegationSupport;
use Gemvc\Mesh\Http\Delegation\OutboundDelegationSupport;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Inbound\HttpInboundAuthenticator;
use Gemvc\Mesh\Http\Inbound\HttpResponseAuthenticator;
use Gemvc\Mesh\Http\Inbound\InboundTransportContext;
use Gemvc\Mesh\Http\Invoke\DestinationMembershipIndex;
use Gemvc\Mesh\Http\Invoke\DestinationTrust;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Invoke\HttpSynchronousInvoker;
use Gemvc\Mesh\Http\Routing\FirstReadyInstanceSelector;
use Gemvc\Mesh\Http\Routing\StaticPeer;
use Gemvc\Mesh\Http\Routing\StaticServiceCatalog;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Delegation\CanonicalGrantRevocationSet;
use Gemvc\Mesh\Identity\Delegation\Rs256DelegatedAuthentication;
use Gemvc\Mesh\Identity\Delegation\Rs256DelegatorGrantAuthority;
use Gemvc\Mesh\Identity\Delegation\Rs256DelegatorGrantVerifier;
use Gemvc\Mesh\Identity\Delegation\Rs256GrantRevocationDirectory;
use Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationIssuer;
use Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationVerifier;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator;

final class DelegatedHttpNodes
{
    public function __construct(
        public readonly NetworkId $network,
        public readonly ServiceId $ledgerId,
        public readonly ServiceId $paymentId,
        public readonly TrustAnchor $issuer,
        public readonly RsaKeyPair $authority,
        public readonly RsaKeyPair $ledgerKeys,
        public readonly RsaKeyPair $paymentKeys,
        public readonly EnrollmentResult $ledgerMembership,
        public readonly EnrollmentResult $paymentMembership,
        public readonly InMemoryMembershipDirectory $directory,
        public readonly ScriptedRevocation $membershipRevocations,
        public readonly Rs256GrantRevocationDirectory $grantRevocations,
        public readonly Rs256DelegatorGrantAuthority $grantAuthority,
        public readonly DelegatorGrant $grant,
        public readonly SignedDocument $signedGrant,
        public readonly RolePermissionMap $roles,
        public readonly FixedClock $clock,
        public readonly ServiceDefinition $definition,
        public readonly InstanceRecord $instance,
        public readonly StaticServiceCatalog $catalog,
        public readonly LocalWorkload $ledgerLocal,
        public readonly LocalWorkload $paymentLocal,
        public readonly HttpInboundAuthenticator $inbound,
        public readonly HttpSynchronousInvoker $invoker,
        public readonly BusinessLoopbackTransport $transport,
        public readonly RecordingTransport $recording,
    ) {
    }

    public static function start(
        RsaKeyPair $authority,
        RsaKeyPair $ledgerKeys,
        RsaKeyPair $paymentKeys,
        bool $allowPlainHttpDelegation = true,
        bool $userEndpoints = true,
        ?ReplayGuard $inboundReplay = null,
        ?bool $allowPlainInbound = null,
        ?InboundTransportContext $loopbackTransport = null,
    ): self {
        $clock = new FixedClock(UtcTimestamp::parse('2026-12-13T22:00:00Z'));
        $issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), $authority->publicPem());
        $directory = new InMemoryMembershipDirectory($issuer);
        $membershipRevocations = new ScriptedRevocation();
        $enrollment = new Rs256Enrollment(
            $authority->privateKey(),
            $issuer,
            new GrantAuthorizer(),
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $directory,
            $membershipRevocations,
            $clock,
            3600,
        );
        $network = new NetworkId('acme');
        $ledgerId = new ServiceId('ledger');
        $paymentId = new ServiceId('payment');
        $ledgerInstance = new InstanceId('ledger-1');
        $paymentInstance = new InstanceId('payment-1');
        $ledgerMembership = self::enroll($enrollment, $network, $ledgerId, $ledgerInstance, $ledgerKeys);
        $paymentMembership = self::enroll($enrollment, $network, $paymentId, $paymentInstance, $paymentKeys);
        $grantAuthority = new Rs256DelegatorGrantAuthority($authority->privateKey(), $issuer);
        $grant = new DelegatorGrant(
            new GrantId('ledger-delegator-2026'),
            1,
            $network,
            $ledgerMembership->credential->credentialId,
            $ledgerMembership->credential->serviceId,
            $ledgerMembership->credential->instanceId,
            $ledgerMembership->credential->publicKeyId,
            $issuer->keyId,
            ['https://auth.example'],
            ['invoice.pay'],
            ['payment'],
            ['Invoice.userPay', 'Invoice.bothPay'],
            TenantRestriction::exact('acme'),
            60,
            0,
            UtcTimestamp::parse('2026-12-13T00:00:00Z'),
            UtcTimestamp::parse('2026-12-14T00:00:00Z'),
        );
        $signedGrant = $grantAuthority->signGrant($grant);
        $grantRevocations = new Rs256GrantRevocationDirectory($issuer);
        $grantRevocations->load($grantAuthority->signRevocationSet(new CanonicalGrantRevocationSet(
            $network,
            $clock->now(),
            UtcTimestamp::parse('2026-12-13T22:01:00Z'),
            [],
        )));
        $definition = self::definition($network, $paymentId, $issuer, $clock, $userEndpoints);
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
        $inboundReplayGuard = $inboundReplay ?? new InMemoryReplayGuard();
        $inboundPlain = $allowPlainInbound ?? $allowPlainHttpDelegation;
        $grantVerifier = new Rs256DelegatorGrantVerifier($directory, $membershipRevocations, $grantRevocations, $issuer);
        $inbound = new HttpInboundAuthenticator(
            new Rs256WorkloadAuthenticator($directory, $issuer, $membershipRevocations, $inboundReplayGuard),
            $userEndpoints ? new MeshCallPermissionEvaluator() : new WorkloadPermissionEvaluator(),
            $definition,
            $network,
            $paymentId,
            'mesh://acme/payment',
            $clock,
            $userEndpoints ? new InboundDelegationSupport(
                new Rs256DelegatedAuthentication(
                    $grantVerifier,
                    new Rs256UserDelegationVerifier($directory, new InMemoryReplayGuard()),
                    $issuer,
                ),
                $inboundPlain,
            ) : null,
        );
        $paymentLocal = new LocalWorkload(
            $paymentMembership->credential,
            $paymentKeys->privateKey(),
            new Rs256Signer($paymentMembership->credential->publicKeyId, $paymentKeys->privateKey()),
            'pay-1',
            'mesh://acme',
        );
        $transport = new BusinessLoopbackTransport(
            $inbound,
            new HttpResponseAuthenticator($paymentLocal),
            "\x00\xFF\xFE",
            'application/octet-stream',
            422,
            $loopbackTransport,
        );
        $recording = new RecordingTransport($transport);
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
        $roles = new RolePermissionMap(['clerk' => ['invoice.pay']]);
        $invoker = new HttpSynchronousInvoker(
            $resolver,
            $recording,
            $ledgerLocal,
            $clock,
            $userEndpoints ? new MeshCallPermissionEvaluator() : new WorkloadPermissionEvaluator(),
            new HttpResponseVerifier($directory, $membershipRevocations, $issuer),
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            [NodeCapability::Business, NodeCapability::SynchronousCommunication],
            $network,
            new DestinationTrust($directory, $membershipRevocations, $issuer, $index),
            $catalog,
            $userEndpoints ? new OutboundDelegationSupport(
                $signedGrant,
                $grant,
                new Rs256UserDelegationIssuer(
                    $ledgerKeys->privateKey(),
                    $ledgerKeys->publicPem(),
                    $directory,
                    $clock,
                    new \Gemvc\Mesh\Contracts\Delegation\DelegationAuthorityPolicy(),
                ),
                $roles,
                $allowPlainHttpDelegation,
            ) : null,
        );

        return new self(
            $network,
            $ledgerId,
            $paymentId,
            $issuer,
            $authority,
            $ledgerKeys,
            $paymentKeys,
            $ledgerMembership,
            $paymentMembership,
            $directory,
            $membershipRevocations,
            $grantRevocations,
            $grantAuthority,
            $grant,
            $signedGrant,
            $roles,
            $clock,
            $definition,
            $instance,
            $catalog,
            $ledgerLocal,
            $paymentLocal,
            $inbound,
            $invoker,
            $transport,
            $recording,
        );
    }

    private static function enroll(
        Rs256Enrollment $enrollment,
        NetworkId $network,
        ServiceId $service,
        InstanceId $instance,
        RsaKeyPair $node,
    ): EnrollmentResult {
        $keyId = MemberKeyId::fromPublicPem($node->publicPem());
        $challenge = $enrollment->issueChallenge($network, $service, $instance, $keyId);

        return $enrollment->enroll(
            new EnrollmentRequest($network, $service, $instance, $keyId, new PublicMaterial($node->publicPem()), $challenge),
            (new Rs256Signer($keyId, $node->privateKey()))->sign($challenge, $keyId),
        );
    }

    private static function definition(
        NetworkId $network,
        ServiceId $paymentId,
        TrustAnchor $issuer,
        InstantClock $clock,
        bool $userEndpoints,
    ): ServiceDefinition {
        $now = $clock->now();
        $later = UtcTimestamp::parse(
            $now->instant->setTimestamp($now->instant->getTimestamp() + 86400)->format('Y-m-d\TH:i:s\Z')
        );
        $endpoints = [
            new HttpEndpoint(
                new OperationRef('Invoice', 'pay', new AuthorizationPolicy(AuthRequirement::Workload, ['invoice.pay']), true),
                HttpMethod::Post,
                '/pay',
            ),
        ];
        if ($userEndpoints) {
            $endpoints[] = new HttpEndpoint(
                new OperationRef('Invoice', 'userPay', new AuthorizationPolicy(AuthRequirement::User, ['invoice.pay']), true),
                HttpMethod::Post,
                '/user-pay',
            );
            $endpoints[] = new HttpEndpoint(
                new OperationRef('Invoice', 'bothPay', new AuthorizationPolicy(AuthRequirement::UserAndWorkload, ['invoice.pay']), true),
                HttpMethod::Post,
                '/both-pay',
            );
        }

        return new ServiceDefinition(
            2,
            $network,
            $paymentId,
            'pay-1',
            new Revision(1),
            $now,
            $later,
            [TransportKind::Http],
            $endpoints,
            [],
            [],
            [$issuer],
        );
    }
}
