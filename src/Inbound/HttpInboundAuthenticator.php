<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Inbound;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Manifest\ServiceDefinition;
use Gemvc\Mesh\Contracts\Security\AuthorizationDecision;
use Gemvc\Mesh\Contracts\Security\PermissionEvaluator;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticationContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticator;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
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
        $tokens = $this->headerValues($request->headers, MeshHttpHeaders::WORKLOAD_TOKEN);
        if (count($tokens) !== 1) {
            throw new AuthenticationFailed('Workload proof is missing or ambiguous.');
        }
        try {
            $payload = ContentMetadata::payloadFrom($request->headers, $request->body);
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('Application payload metadata is invalid.', 0, $exception);
        }
        $binding = HttpRequestBinding::digest(
            $method->value,
            $this->localService->value,
            $request->path,
            $request->query,
            $payload,
        );
        $workload = $this->authenticator->authenticate(
            new UnverifiedMaterial(WorkloadProof::SCHEME, $tokens[0]),
            new WorkloadAuthenticationContext(
                $this->networkId,
                $this->audience,
                $this->localService,
                $this->clock->now(),
                $binding,
            ),
        );
        $decision = $this->permissions->evaluate($workload, $endpoint->operation->policy);
        if ($decision !== AuthorizationDecision::Allow) {
            throw new AuthorizationDenied('Endpoint is not authorized for this workload.');
        }

        return new VerifiedInboundCall(
            $workload,
            $endpoint,
            $payload,
            $binding,
            $this->proofNonce($tokens[0]),
            $this->audience,
        );
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<string>
     */
    private function headerValues(array $headers, string $name): array
    {
        $needle = strtolower($name);
        $values = [];
        foreach ($headers as $entry) {
            if (strtolower($entry[0]) === $needle) {
                $values[] = $entry[1];
            }
        }

        return $values;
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
