<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Invoke;

use Gemvc\Mesh\Contracts\Discovery\ResolveQuery;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Manifest\TransportKind;
use Gemvc\Mesh\Contracts\Node\CapabilitySet;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Security\AuthorizationDecision;
use Gemvc\Mesh\Contracts\Security\PermissionEvaluator;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Contracts\Transport\InvocationResponse;
use Gemvc\Mesh\Contracts\Transport\SynchronousInvoker;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Destination\DestinationGuard;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;

final class HttpSynchronousInvoker implements SynchronousInvoker
{
    /**
     * @param list<NodeCapability> $installed
     * @param list<NodeCapability> $enabled
     */
    public function __construct(
        private readonly StaticServiceResolver $resolver,
        private readonly HttpRoundTrip $transport,
        private readonly LocalWorkload $local,
        private readonly InstantClock $clock,
        private readonly PermissionEvaluator $permissions,
        private readonly HttpResponseVerifier $responses,
        private readonly array $installed,
        private readonly array $enabled,
        private readonly NetworkId $networkId,
    ) {
    }

    public function invoke(InvocationRequest $request): InvocationResponse
    {
        $now = $this->clock->now();
        $effective = CapabilitySet::effective(
            $this->installed,
            $this->enabled,
            $this->local->credential->authorizedCapabilities->capabilities,
        );
        if (!$effective->allows(NodeCapability::SynchronousCommunication)) {
            throw new AuthorizationDenied('synchronous_communication is not an effective capability.');
        }
        $target = $this->resolver->resolveRoute(
            new ResolveQuery(
                $request->route->serviceId,
                $this->local->contractVersion,
                TransportKind::Http,
                NodeCapability::SynchronousCommunication,
                $now,
            ),
            $request->route,
        );
        $peer = $this->resolver->catalog()->peerByInstance(
            $target->instance->serviceId,
            $target->instance->instanceId,
        );
        DestinationGuard::assertAllowed($target->instance, $peer->policy);
        $decision = $this->permissions->evaluate(
            $this->localContext(),
            $target->endpoint->operation->policy,
        );
        if ($decision !== AuthorizationDecision::Allow) {
            throw new AuthorizationDenied('Destination endpoint is not authorized.');
        }
        $url = DestinationGuard::requestUrl($target->instance, $target->endpoint->path);
        if ($request->query !== []) {
            $url .= '?' . http_build_query($request->query, '', '&', PHP_QUERY_RFC3986);
        }
        $binding = HttpRequestBinding::digest(
            $request->route->httpMethod->value,
            $request->route->serviceId->value,
            $target->endpoint->path,
            $request->query,
            $request->payload,
        );
        $nonce = bin2hex(random_bytes(16));
        $ttl = max(1, min(60, (int) ceil($request->deadlineSeconds)));
        $audience = $this->local->audienceFor($request->route->serviceId->value);
        $proof = WorkloadProof::sign(
            $this->local->memberKey,
            $this->local->credential,
            $audience,
            $request->route->serviceId,
            $now,
            $ttl,
            $nonce,
            $binding,
        );
        $headers = $this->outgoingHeaders($request, $proof->material);
        $https = str_starts_with($url, 'https:');
        $raw = $this->transport->execute(new OutboundHttpRequest(
            $request->route->httpMethod->value,
            $url,
            $headers,
            $request->payload->bytes,
            $request->deadlineSeconds,
            $https,
            $peer->policy->tlsCaFile,
            $peer->policy->allowedPeerAddresses,
            DestinationGuard::resolvePins($target->instance, $peer->policy),
        ));
        try {
            $payload = ContentMetadata::payloadFrom($raw->headers, $raw->body);
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('HTTP response payload metadata is invalid.', 0, $exception);
        }
        $this->responses->verify(
            $raw,
            $payload,
            $audience,
            $binding,
            $nonce,
            $this->networkId,
            $target->instance,
            $this->clock->now(),
        );

        return new InvocationResponse(
            $raw->status,
            new HeaderMap(ContentMetadata::withoutPayloadMetadata($this->applicationHeaders($raw->headers))),
            $payload,
        );
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    private function applicationHeaders(array $headers): array
    {
        $kept = [];
        foreach ($headers as $entry) {
            $name = strtolower($entry[0]);
            if (
                $name === strtolower(MeshHttpHeaders::WORKLOAD_TOKEN)
                || $name === strtolower(MeshHttpHeaders::RESPONSE_DOCUMENT)
                || $name === strtolower(MeshHttpHeaders::RESPONSE_SIGNATURE)
                || $name === strtolower(MeshHttpHeaders::SCHEMA_REF)
                || $name === 'connection'
                || $name === 'keep-alive'
                || $name === 'transfer-encoding'
                || $name === 'te'
                || $name === 'trailer'
                || $name === 'upgrade'
                || $name === 'proxy-authorization'
                || $name === 'proxy-authenticate'
            ) {
                continue;
            }
            $kept[] = $entry;
        }

        return $kept;
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    private function outgoingHeaders(InvocationRequest $request, string $proof): array
    {
        foreach ($request->headers->entries as $entry) {
            $name = strtolower($entry[0]);
            if (
                $name === strtolower(MeshHttpHeaders::WORKLOAD_TOKEN)
                || $name === strtolower(MeshHttpHeaders::RESPONSE_DOCUMENT)
                || $name === strtolower(MeshHttpHeaders::RESPONSE_SIGNATURE)
            ) {
                throw new AuthenticationFailed('Caller identity headers are not accepted.');
            }
        }
        $headers = $request->headers->entries;
        $headers[] = [MeshHttpHeaders::WORKLOAD_TOKEN, $proof];

        return ContentMetadata::requestHeaders($request->payload, $headers);
    }

    private function localContext(): \Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext
    {
        return new \Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext(
            $this->local->credential->networkId,
            $this->local->credential->serviceId,
            $this->local->credential->instanceId,
            $this->local->credential->credentialId,
        );
    }
}
