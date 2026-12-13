<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Inbound;

use Gemvc\Mesh\Contracts\Delegation\DelegationBinding;
use Gemvc\Mesh\Contracts\Delegation\DelegationVerificationContext;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationStatement;
use Gemvc\Mesh\Contracts\Delegation\VerifiedUserDelegation;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Manifest\ServiceDefinition;
use Gemvc\Mesh\Contracts\Security\AuthorizationDecision;
use Gemvc\Mesh\Contracts\Security\AuthorizationPolicy;
use Gemvc\Mesh\Contracts\Security\AuthRequirement;
use Gemvc\Mesh\Contracts\Security\PermissionEvaluator;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticationContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticator;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Delegation\InboundDelegationSupport;
use Gemvc\Mesh\Http\Headers\MeshSecurityHeaders;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;

final class HttpInboundAuthenticator
{
    public function __construct(
        private readonly WorkloadAuthenticator $authenticator,
        private readonly PermissionEvaluator $permissions,
        private readonly ServiceDefinition $localDefinition,
        private readonly NetworkId $networkId,
        private readonly ServiceId $localService,
        private readonly string $audience,
        private readonly InstantClock $clock,
        private readonly ?InboundDelegationSupport $delegation = null,
    ) {
    }

    public function authenticate(ReceivedHttpRequest $request): VerifiedInboundCall
    {
        $method = HttpMethod::tryFrom($request->method);
        if ($method === null) {
            throw new AuthenticationFailed('HTTP method is not supported.');
        }
        $endpoint = null;
        foreach ($this->localDefinition->httpEndpoints as $candidate) {
            if ($candidate->path === $request->path && $candidate->httpMethod === $method) {
                $endpoint = $candidate;
                break;
            }
        }
        if ($endpoint === null) {
            throw new RouteNotRegisteredException('HTTP endpoint is not published.');
        }
        MeshSecurityHeaders::rejectSpoofedUserHeaders($request->headers);
        $this->rejectUntrustedForwardedProto($request);
        $token = MeshSecurityHeaders::workloadToken($request->headers);
        $delegated = MeshSecurityHeaders::isDelegated($request->headers);
        try {
            $payload = ContentMetadata::payloadFrom($request->headers, $request->body);
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('Application payload metadata is invalid.', 0, $exception);
        }
        $fields = HttpRequestBinding::fields(
            $method->value,
            $this->localService->value,
            $request->path,
            $request->query,
            $payload,
        );
        $profileW = HttpRequestBinding::digest(
            $method->value,
            $this->localService->value,
            $request->path,
            $request->query,
            $payload,
        );
        $workloadBinding = $profileW;
        $userDelegation = null;
        if ($delegated) {
            $this->assertDelegatedHttps($request);
            $support = $this->delegation;
            if (!$support instanceof InboundDelegationSupport) {
                throw new AuthenticationFailed('User delegation is not configured.');
            }
            $grantDocument = MeshSecurityHeaders::decodeGrant($request->headers);
            $statementToken = MeshSecurityHeaders::statement($request->headers);
            $statementJson = $this->compactPayload($statementToken);
            $workloadBinding = DelegationBinding::profileD($fields, $grantDocument->payloadJson, $statementJson);
            $workload = $this->authenticator->authenticate(
                new UnverifiedMaterial(WorkloadProof::SCHEME, $token),
                new WorkloadAuthenticationContext(
                    $this->networkId,
                    $this->audience,
                    $this->localService,
                    $this->clock->now(),
                    $workloadBinding,
                ),
            );
            $userDelegation = $support->authentication->verify(
                $grantDocument,
                new UnverifiedMaterial(UserDelegationStatement::SCHEME, $statementToken),
                $workload,
                new DelegationVerificationContext(
                    $this->networkId,
                    $this->localService,
                    $endpoint->operation->apiService,
                    $endpoint->operation->apiMethod,
                    $profileW,
                    $this->clock->now(),
                ),
            );
        } else {
            $workload = $this->authenticator->authenticate(
                new UnverifiedMaterial(WorkloadProof::SCHEME, $token),
                new WorkloadAuthenticationContext(
                    $this->networkId,
                    $this->audience,
                    $this->localService,
                    $this->clock->now(),
                    $workloadBinding,
                ),
            );
        }
        $this->authorize($workload, $userDelegation, $endpoint->operation->policy);

        return new VerifiedInboundCall(
            $workload,
            $endpoint,
            $payload,
            $workloadBinding,
            $this->proofNonce($token),
            $this->audience,
            $userDelegation,
        );
    }

    private function authorize(
        VerifiedWorkloadContext $workload,
        ?VerifiedUserDelegation $delegation,
        AuthorizationPolicy $policy,
    ): void {
        if ($policy->requirement === AuthRequirement::User || $policy->requirement === AuthRequirement::UserAndWorkload) {
            if (!$delegation instanceof VerifiedUserDelegation) {
                throw new AuthorizationDenied('Endpoint is not authorized for this workload.');
            }
            foreach ($policy->permissions as $permission) {
                if (!in_array($permission, $delegation->permissions, true)) {
                    throw new AuthorizationDenied('Delegated permissions are insufficient.');
                }
            }
            $subject = $delegation->delegated;
        } else {
            $subject = $delegation instanceof VerifiedUserDelegation ? $delegation->delegated : $workload;
        }
        $decision = $this->permissions->evaluate($subject, $policy);
        if ($decision !== AuthorizationDecision::Allow) {
            throw new AuthorizationDenied('Endpoint is not authorized for this workload.');
        }
    }

    private function assertDelegatedHttps(ReceivedHttpRequest $request): void
    {
        $https = $request->transport instanceof InboundTransportContext && $request->transport->https();
        $allowPlain = $this->delegation instanceof InboundDelegationSupport && $this->delegation->allowPlainHttpDelegation;
        if (!$https && !$allowPlain) {
            throw new AuthenticationFailed('User delegation requires HTTPS.');
        }
    }

    private function rejectUntrustedForwardedProto(ReceivedHttpRequest $request): void
    {
        $forwarded = MeshSecurityHeaders::values($request->headers, 'x-forwarded-proto');
        if ($forwarded === []) {
            return;
        }
        $trusted = $request->transport instanceof InboundTransportContext && $request->transport->trustedProxy;
        if (!$trusted) {
            throw new AuthenticationFailed('Forwarded proxy metadata is not trusted.');
        }
    }

    private function compactPayload(string $token): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[1] === '') {
            throw new AuthenticationFailed('User delegation statement is not a compact RS256 JWS.');
        }
        try {
            return Base64Url::decode($parts[1]);
        } catch (\InvalidArgumentException $exception) {
            throw new AuthenticationFailed('User delegation statement is not a compact RS256 JWS.', 0, $exception);
        }
    }

    private function proofNonce(string $token): string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new AuthenticationFailed('Workload proof is not a compact RS256 JWS.');
        }
        try {
            $claims = json_decode(Base64Url::decode($parts[1]), true, 8, JSON_THROW_ON_ERROR);
        } catch (\InvalidArgumentException|\JsonException) {
            throw new AuthenticationFailed('Workload proof nonce is missing.');
        }
        if (!is_array($claims) || !isset($claims['jti']) || !is_string($claims['jti'])) {
            throw new AuthenticationFailed('Workload proof nonce is missing.');
        }

        return $claims['jti'];
    }
}
