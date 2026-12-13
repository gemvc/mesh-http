<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpEndpoint;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Manifest\OperationRef;
use Gemvc\Mesh\Contracts\Manifest\ServiceDefinition;
use Gemvc\Mesh\Contracts\Manifest\TransportKind;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Security\AuthorizationPolicy;
use Gemvc\Mesh\Contracts\Security\AuthRequirement;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Inbound\HttpInboundAuthenticator;
use Gemvc\Mesh\Http\Inbound\HttpResponseAuthenticator;
use Gemvc\Mesh\Http\Inbound\ReceivedHttpRequest;
use Gemvc\Mesh\Http\Inbound\VerifiedInboundCall;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;
use Gemvc\Mesh\Http\Tests\Integration\TwoNodeHttpFixture;
use Gemvc\Mesh\Http\Tests\Support\FixedClock;
use Gemvc\Mesh\Http\Tests\Support\ScriptedRevocation;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Workload\RequestBinding;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;
use PHPUnit\Framework\TestCase;

/**
 * @phpstan-import-type FixtureArray from TwoNodeHttpFixture
 */
final class TransportBoundarySecurityTest extends TestCase
{
    public function testReplayOfTheSameWorkloadProofIsRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $replays = new InMemoryReplayGuard();
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, $replays, null, $clock);
        $request = $this->signedRequest($fixture, $clock, new ApplicationPayload('{"a":1}', 'application/json'));
        $inbound->authenticate($request);
        $this->expectException(AuthenticationFailed::class);
        $inbound->authenticate($request);
    }

    public function testModifiedMethodPathQueryBodyAndContentTypeAreRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $payload = new ApplicationPayload('{"a":1}', 'application/json');
        $good = $this->signedRequest($fixture, $clock, $payload);
        $rejected = 0;
        foreach ([
            $this->withMethod($good, 'PUT'),
            $this->withPath($good, '/payx'),
            new ReceivedHttpRequest($good->method, $good->path, ['order' => '2'], $good->headers, $good->body),
            new ReceivedHttpRequest($good->method, $good->path, $good->query, $good->headers, '{"a":2}'),
            new ReceivedHttpRequest(
                $good->method,
                $good->path,
                $good->query,
                $this->replaceHeader($good->headers, 'Content-Type', 'text/plain'),
                $good->body,
            ),
        ] as $tampered) {
            try {
                TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock)
                    ->authenticate($tampered);
                self::fail('Tampered request was accepted.');
            } catch (AuthenticationFailed | \Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException) {
                $rejected++;
            }
        }
        self::assertSame(5, $rejected);
    }

    public function testMissingAndInvalidProofsAreRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $this->expectException(AuthenticationFailed::class);
        $inbound->authenticate(new ReceivedHttpRequest('POST', '/pay', [], [['Content-Type', 'application/json']], '{}'));
    }

    public function testInvalidCompactProofIsRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $this->expectException(AuthenticationFailed::class);
        $inbound->authenticate(new ReceivedHttpRequest(
            'POST',
            '/pay',
            [],
            [
                ['Content-Type', 'application/json'],
                [MeshHttpHeaders::WORKLOAD_TOKEN, 'not-a-jws'],
            ],
            '{}',
        ));
    }

    public function testExpiredProofIsRejected(): void
    {
        $issued = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $later = new FixedClock(UtcTimestamp::parse('2026-06-01T00:02:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($issued);
        $request = $this->signedRequest($fixture, $issued, new ApplicationPayload('x'), 60);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $later);
        $this->expectException(AuthenticationFailed::class);
        $inbound->authenticate($request);
    }

    public function testWrongAudienceNetworkAndDestinationAreRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $payload = new ApplicationPayload('x');
        $request = $this->signedRequest($fixture, $clock, $payload);
        $wrongAudience = TwoNodeHttpFixture::inbound(
            $fixture,
            TwoNodeHttpFixture::PAYMENT,
            new InMemoryReplayGuard(),
            null,
            $clock,
            'mesh://acme/other',
        );
        try {
            $wrongAudience->authenticate($request);
            self::fail('Wrong audience was accepted.');
        } catch (AuthenticationFailed) {
        }
        $asLedger = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::LEDGER, new InMemoryReplayGuard(), null, $clock);
        $this->expectException(\Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException::class);
        $asLedger->authenticate($request);
    }

    public function testUserRequirementIsUnauthorizedAtTheHttpBoundary(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $issuer = TwoNodeHttpFixture::issuer($fixture);
        $definition = new ServiceDefinition(
            2,
            new NetworkId($fixture['network_id']),
            new ServiceId(TwoNodeHttpFixture::PAYMENT),
            TwoNodeHttpFixture::CONTRACT_VERSION,
            new Revision(1),
            $clock->now(),
            UtcTimestamp::parse('2026-06-02T00:00:00Z'),
            [TransportKind::Http],
            [
                new HttpEndpoint(
                    new OperationRef('Invoice', 'admin', new AuthorizationPolicy(AuthRequirement::User, ['invoice.admin']), true),
                    HttpMethod::Post,
                    '/admin',
                ),
            ],
            [],
            [],
            [$issuer],
        );
        $inbound = new HttpInboundAuthenticator(
            new \Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator(
                TwoNodeHttpFixture::directory($fixture),
                $issuer,
                new \Gemvc\Mesh\Http\Tests\Support\AbsentRevocation(),
                new InMemoryReplayGuard(),
            ),
            new WorkloadPermissionEvaluator(),
            $definition,
            new NetworkId($fixture['network_id']),
            new ServiceId(TwoNodeHttpFixture::PAYMENT),
            'mesh://' . $fixture['network_id'] . '/payment',
            $clock,
        );
        $local = TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER);
        $payload = new ApplicationPayload('x');
        $binding = HttpRequestBinding::digest('POST', 'payment', '/admin', [], $payload);
        $proof = WorkloadProof::sign(
            $local->memberKey,
            $local->credential,
            $local->audienceFor('payment'),
            new ServiceId('payment'),
            $clock->now(),
            60,
            bin2hex(random_bytes(16)),
            $binding,
        );
        $this->expectException(AuthorizationDenied::class);
        $inbound->authenticate(new ReceivedHttpRequest(
            'POST',
            '/admin',
            [],
            ContentMetadata::requestHeaders($payload, [[MeshHttpHeaders::WORKLOAD_TOKEN, $proof->material]]),
            $payload->bytes,
        ));
    }

    public function testLegacyBindingV1IsRejectedOnTheHttpBoundary(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $local = TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER);
        $payload = new ApplicationPayload('x');
        $legacy = RequestBinding::encode('POST', 'payment', '/pay', ['order' => '1'], $payload->bytes);
        $proof = WorkloadProof::sign(
            $local->memberKey,
            $local->credential,
            $local->audienceFor('payment'),
            new ServiceId('payment'),
            $clock->now(),
            60,
            bin2hex(random_bytes(16)),
            $legacy,
        );
        $this->expectException(AuthenticationFailed::class);
        $inbound->authenticate(new ReceivedHttpRequest(
            'POST',
            '/pay',
            ['order' => '1'],
            ContentMetadata::requestHeaders($payload, [[MeshHttpHeaders::WORKLOAD_TOKEN, $proof->material]]),
            $payload->bytes,
        ));
    }

    public function testRevokedStaleAndUnavailableMembershipsAreRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $payload = new ApplicationPayload('x');
        $rejected = 0;
        foreach ([
            RevocationObservationKind::Effective,
            RevocationObservationKind::Stale,
            RevocationObservationKind::Unavailable,
        ] as $kind) {
            $revocations = new ScriptedRevocation();
            $revocations->kind = $kind;
            $inbound = TwoNodeHttpFixture::inbound(
                $fixture,
                TwoNodeHttpFixture::PAYMENT,
                new InMemoryReplayGuard(),
                $revocations,
                $clock,
            );
            try {
                $inbound->authenticate($this->signedRequest($fixture, $clock, $payload));
                self::fail($kind->value . ' revocation was accepted.');
            } catch (AuthenticationFailed) {
                $rejected++;
            }
        }
        self::assertSame(3, $rejected);
    }

    public function testResponseStatusBodyMetadataAndSubstitutionAreRejected(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $payload = new ApplicationPayload("\x00\x01", 'application/octet-stream');
        $call = $inbound->authenticate($this->signedRequest($fixture, $clock, $payload, 60, []));
        $responder = TwoNodeHttpFixture::responder($fixture, TwoNodeHttpFixture::PAYMENT);
        $ok = new ApplicationPayload('ok', 'text/plain');
        $signed = $responder->sign($call, 200, $ok, new HeaderMap([]));
        $verifier = new HttpResponseVerifier(
            TwoNodeHttpFixture::directory($fixture),
            new \Gemvc\Mesh\Http\Tests\Support\AbsentRevocation(),
            TwoNodeHttpFixture::issuer($fixture),
        );
        $instance = new InstanceRecord(
            new ServiceId($fixture['nodes'][TwoNodeHttpFixture::PAYMENT]['service_id']),
            new InstanceId($fixture['nodes'][TwoNodeHttpFixture::PAYMENT]['instance_id']),
            new Revision(1),
            'http://127.0.0.1:1',
            UtcTimestamp::parse('2026-12-31T00:00:00Z'),
        );
        $network = new NetworkId($fixture['network_id']);
        $audience = 'mesh://' . $fixture['network_id'] . '/payment';
        $statement = $verifier->verify(new RawHttpResponse(200, $signed, $ok->bytes), $ok, $audience, $call->requestBinding, $call->requestJti, $network, $instance, $clock->now());
        self::assertSame(200, $statement->status);
        $rejected = 0;

        try {
            $verifier->verify(new RawHttpResponse(201, $signed, $ok->bytes), $ok, $audience, $call->requestBinding, $call->requestJti, $network, $instance, $clock->now());
            self::fail('Modified status was accepted.');
        } catch (AuthenticationFailed) {
            $rejected++;
        }
        $other = new ApplicationPayload('no', 'text/plain');
        try {
            $verifier->verify(new RawHttpResponse(200, $signed, $other->bytes), $other, $audience, $call->requestBinding, $call->requestJti, $network, $instance, $clock->now());
            self::fail('Modified body was accepted.');
        } catch (AuthenticationFailed) {
            $rejected++;
        }
        $typed = new ApplicationPayload('ok', 'application/json');
        try {
            $verifier->verify(new RawHttpResponse(200, $signed, $typed->bytes), $typed, $audience, $call->requestBinding, $call->requestJti, $network, $instance, $clock->now());
            self::fail('Modified content type was accepted.');
        } catch (AuthenticationFailed) {
            $rejected++;
        }

        $secondInbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $second = $secondInbound->authenticate($this->signedRequest($fixture, $clock, $payload, 60, ['n' => '2']));
        try {
            $verifier->verify(
                new RawHttpResponse(200, $signed, $ok->bytes),
                $ok,
                $audience,
                $second->requestBinding,
                $second->requestJti,
                $network,
                $instance,
                $clock->now(),
            );
            self::fail('Response substitution was accepted.');
        } catch (AuthenticationFailed) {
            $rejected++;
        }
        self::assertSame(4, $rejected);
    }

    public function testRequestProofDoesNotAuthenticateTheResponse(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $inbound = TwoNodeHttpFixture::inbound($fixture, TwoNodeHttpFixture::PAYMENT, new InMemoryReplayGuard(), null, $clock);
        $payload = new ApplicationPayload('x');
        $request = $this->signedRequest($fixture, $clock, $payload);
        $call = $inbound->authenticate($request);
        $token = '';
        foreach ($request->headers as $entry) {
            if (strtolower($entry[0]) === strtolower(MeshHttpHeaders::WORKLOAD_TOKEN)) {
                $token = $entry[1];
            }
        }
        $ok = new ApplicationPayload('ok');
        $headers = ContentMetadata::requestHeaders($ok, [
            [MeshHttpHeaders::RESPONSE_DOCUMENT, HttpResponseStatement::fromPayload(
                $call->audience,
                $call->requestBinding,
                $call->requestJti,
                $call->workload->networkId,
                $call->workload->serviceId,
                $call->workload->instanceId,
                $call->workload->credentialId,
                200,
                $ok,
            )->canonicalJson()],
            [MeshHttpHeaders::RESPONSE_SIGNATURE, $token],
        ]);
        $verifier = new HttpResponseVerifier(
            TwoNodeHttpFixture::directory($fixture),
            new \Gemvc\Mesh\Http\Tests\Support\AbsentRevocation(),
            TwoNodeHttpFixture::issuer($fixture),
        );
        $this->expectException(AuthenticationFailed::class);
        $verifier->verify(
            new RawHttpResponse(200, $headers, $ok->bytes),
            $ok,
            $call->audience,
            $call->requestBinding,
            $call->requestJti,
            new NetworkId($fixture['network_id']),
            new InstanceRecord(
                new ServiceId($fixture['nodes'][TwoNodeHttpFixture::PAYMENT]['service_id']),
                new InstanceId($fixture['nodes'][TwoNodeHttpFixture::PAYMENT]['instance_id']),
                new Revision(1),
                'http://127.0.0.1:1',
                UtcTimestamp::parse('2026-12-31T00:00:00Z'),
            ),
            $clock->now(),
        );
    }

    /**
     * @param FixtureArray $fixture
     * @param array<string, string> $query
     */
    private function signedRequest(
        array $fixture,
        FixedClock $clock,
        ApplicationPayload $payload,
        int $ttl = 60,
        array $query = ['order' => '1'],
    ): ReceivedHttpRequest {
        $local = TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER);
        $binding = HttpRequestBinding::digest('POST', 'payment', '/pay', $query, $payload);
        $proof = WorkloadProof::sign(
            $local->memberKey,
            $local->credential,
            $local->audienceFor('payment'),
            new ServiceId('payment'),
            $clock->now(),
            $ttl,
            bin2hex(random_bytes(16)),
            $binding,
        );

        return new ReceivedHttpRequest(
            'POST',
            '/pay',
            $query,
            ContentMetadata::requestHeaders($payload, [[MeshHttpHeaders::WORKLOAD_TOKEN, $proof->material]]),
            $payload->bytes,
        );
    }

    private function withMethod(ReceivedHttpRequest $request, string $method): ReceivedHttpRequest
    {
        return new ReceivedHttpRequest($method, $request->path, $request->query, $request->headers, $request->body);
    }

    private function withPath(ReceivedHttpRequest $request, string $path): ReceivedHttpRequest
    {
        return new ReceivedHttpRequest($request->method, $path, $request->query, $request->headers, $request->body);
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    private function replaceHeader(array $headers, string $name, string $value): array
    {
        $out = [];
        foreach ($headers as $entry) {
            if (strtolower($entry[0]) === strtolower($name)) {
                $out[] = [$entry[0], $value];
            } else {
                $out[] = $entry;
            }
        }

        return $out;
    }
}
