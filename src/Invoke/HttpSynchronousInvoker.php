<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Invoke;

use Gemvc\Mesh\Contracts\Discovery\ResolvedTarget;
use Gemvc\Mesh\Contracts\Discovery\ResolveQuery;
use Gemvc\Mesh\Contracts\Discovery\ServiceResolver;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Manifest\TransportKind;
use Gemvc\Mesh\Contracts\Node\CapabilitySet;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Delegation\DelegationBinding;
use Gemvc\Mesh\Contracts\Security\AuthorizationDecision;
use Gemvc\Mesh\Contracts\Security\DelegatedUserContext;
use Gemvc\Mesh\Contracts\Security\PermissionEvaluator;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Contracts\Transport\InvocationResponse;
use Gemvc\Mesh\Contracts\Transport\SynchronousInvoker;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Delegation\OutboundDelegationSupport;
use Gemvc\Mesh\Http\Delegation\UserDelegationCall;
use Gemvc\Mesh\Http\Destination\DestinationGuard;
use Gemvc\Mesh\Http\Destination\DestinationPolicyLookup;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Headers\MeshSecurityHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Routing\LogicalRouteResolver;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Http\Transport\HttpRoundTrip;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;

final class HttpSynchronousInvoker implements SynchronousInvoker
{
    /**
     * @param list<NodeCapability> $installed
     * @param list<NodeCapability> $enabled
     */
    public function __construct(
        private readonly ServiceResolver $resolver,
        private readonly HttpRoundTrip $transport,
        private readonly LocalWorkload $local,
        private readonly InstantClock $clock,
        private readonly PermissionEvaluator $permissions,
        private readonly HttpResponseVerifier $responses,
        private readonly array $installed,
        private readonly array $enabled,
        private readonly NetworkId $networkId,
        private readonly DestinationTrust $destinations,
        private readonly ?DestinationPolicyLookup $policies = null,
        private readonly ?OutboundDelegationSupport $delegation = null,
    ) {
    }

    public function invoke(InvocationRequest $request): InvocationResponse
    {
        if ($request->subject instanceof VerifiedUserContext || $request->subject instanceof DelegatedUserContext) {
            throw new AuthorizationDenied('User delegation must not be sent as a workload-only request.');
        }

        return $this->dispatch($request, null);
    }

    public function invokeDelegated(InvocationRequest $request, UserDelegationCall $user): InvocationResponse
    {
        if (!$this->delegation instanceof OutboundDelegationSupport) {
            throw new AuthorizationDenied('User delegation is not configured.');
        }

        return $this->dispatch($request, $user);
    }

    private function dispatch(InvocationRequest $request, ?UserDelegationCall $user): InvocationResponse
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
        $query = new ResolveQuery(
            $request->route->serviceId,
            $this->local->contractVersion,
            TransportKind::Http,
            NodeCapability::SynchronousCommunication,
            $now,
        );
        $target = $this->resolveTarget($query, $request);
        $policy = $this->policyFor($target);
        DestinationGuard::assertAllowed($target->instance, $policy);
        $this->destinations->assertSendable($this->networkId, $target->instance, $now);
        $subject = $user instanceof UserDelegationCall
            ? new DelegatedUserContext($user->user, $this->localContext())
            : $this->localContext();
        $decision = $this->permissions->evaluate(
            $subject,
            $target->endpoint->operation->policy,
        );
        if ($decision !== AuthorizationDecision::Allow) {
            throw new AuthorizationDenied('Destination endpoint is not authorized.');
        }
        $url = DestinationGuard::requestUrl($target->instance, $target->endpoint->path);
        if ($request->query !== []) {
            $url .= '?' . http_build_query($request->query, '', '&', PHP_QUERY_RFC3986);
        }
        $fields = HttpRequestBinding::fields(
            $request->route->httpMethod->value,
            $request->route->serviceId->value,
            $target->endpoint->path,
            $request->query,
            $request->payload,
        );
        $profileW = HttpRequestBinding::digest(
            $request->route->httpMethod->value,
            $request->route->serviceId->value,
            $target->endpoint->path,
            $request->query,
            $request->payload,
        );
        $https = str_starts_with($url, 'https:');
        $proofBinding = $profileW;
        $delegationHeaders = [];
        if ($user instanceof UserDelegationCall) {
            if (!$this->delegation instanceof OutboundDelegationSupport) {
                throw new AuthorizationDenied('User delegation is not configured.');
            }
            if (!$https && !$this->delegation->allowPlainHttpDelegation) {
                throw new TransportException('User delegation requires HTTPS.');
            }
            $ttlSeconds = max(1, min(60, (int) ceil($request->deadlineSeconds)));
            $statement = $this->delegation->issuer->issue(
                $this->delegation->grant,
                $user->user,
                $this->localContext(),
                $this->delegation->rolePermissions,
                $request->route->serviceId->value,
                $request->route->apiService,
                $request->route->apiMethod,
                $profileW,
                $ttlSeconds,
                $user->sourceUserExpiresAt,
                $user->tenant,
                $user->requestedPermissions,
            );
            $statementJson = $this->compactPayload($statement->material);
            $proofBinding = DelegationBinding::profileD(
                $fields,
                $this->delegation->signedGrant->payloadJson,
                $statementJson,
            );
            $delegationHeaders = MeshSecurityHeaders::encodeGrant($this->delegation->signedGrant);
            $delegationHeaders[] = [MeshHttpHeaders::USER_DELEGATION, $statement->material];
        }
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
            $proofBinding,
        );
        $headers = $this->outgoingHeaders($request, $proof->material, $delegationHeaders);
        $raw = $this->transport->execute(new OutboundHttpRequest(
            $request->route->httpMethod->value,
            $url,
            $headers,
            $request->payload->bytes,
            $request->deadlineSeconds,
            $https,
            $policy->tlsCaFile,
            $policy->allowedPeerAddresses,
            DestinationGuard::resolvePins($target->instance, $policy),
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
            $proofBinding,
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
        return MeshSecurityHeaders::stripSecurity($headers);
    }

    /**
     * @param list<array{0: string, 1: string}> $delegationHeaders
     * @return list<array{0: string, 1: string}>
     */
    private function outgoingHeaders(InvocationRequest $request, string $proof, array $delegationHeaders): array
    {
        foreach ($request->headers->entries as $entry) {
            $name = strtolower($entry[0]);
            if (
                $name === strtolower(MeshHttpHeaders::WORKLOAD_TOKEN)
                || $name === strtolower(MeshHttpHeaders::RESPONSE_DOCUMENT)
                || $name === strtolower(MeshHttpHeaders::RESPONSE_SIGNATURE)
                || $name === strtolower(MeshHttpHeaders::DELEGATOR_GRANT)
                || $name === strtolower(MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE)
                || $name === strtolower(MeshHttpHeaders::USER_DELEGATION)
                || $name === 'x-user-id'
                || $name === 'x-user-role'
                || $name === 'x-tenant-id'
            ) {
                throw new AuthenticationFailed('Caller identity headers are not accepted.');
            }
        }
        $headers = $request->headers->entries;
        $headers[] = [MeshHttpHeaders::WORKLOAD_TOKEN, $proof];
        foreach ($delegationHeaders as $entry) {
            $headers[] = $entry;
        }

        return ContentMetadata::requestHeaders($request->payload, $headers);
    }

    private function compactPayload(string $token): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[1] === '') {
            throw new AuthenticationFailed('User delegation statement is not a compact RS256 JWS.');
        }

        return Base64Url::decode($parts[1]);
    }

    private function resolveTarget(ResolveQuery $query, InvocationRequest $request): ResolvedTarget
    {
        if ($this->resolver instanceof LogicalRouteResolver) {
            return $this->resolver->resolveRoute($query, $request->route);
        }
        $target = $this->resolver->resolve($query, $request->route->apiService, $request->route->apiMethod);
        if ($target->endpoint->httpMethod !== $request->route->httpMethod) {
            throw new RouteNotRegisteredException('Resolved HTTP method does not match the logical route.');
        }

        return $target;
    }

    private function policyFor(ResolvedTarget $target): TransportPolicy
    {
        if ($this->policies instanceof DestinationPolicyLookup) {
            return $this->policies->policyFor($target->instance->serviceId, $target->instance->instanceId);
        }
        if ($this->resolver instanceof StaticServiceResolver) {
            return $this->resolver->catalog()->policyFor(
                $target->instance->serviceId,
                $target->instance->instanceId,
            );
        }

        throw new TransportException('Destination transport policy is not configured.');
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
