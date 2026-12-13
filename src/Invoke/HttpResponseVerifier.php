<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Invoke;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;

final class HttpResponseVerifier
{
    public function __construct(
        private readonly MembershipDirectory $memberships,
        private readonly NetworkRevocationSource $revocations,
        private readonly \Gemvc\Mesh\Contracts\Identity\TrustAnchor $issuer,
    ) {
    }

    public function verify(
        RawHttpResponse $raw,
        ApplicationPayload $payload,
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        InstanceRecord $instance,
        UtcTimestamp $now,
    ): HttpResponseStatement {
        $documents = $this->values($raw->headers, MeshHttpHeaders::RESPONSE_DOCUMENT);
        $signatures = $this->values($raw->headers, MeshHttpHeaders::RESPONSE_SIGNATURE);
        if (count($documents) !== 1 || count($signatures) !== 1) {
            throw new AuthenticationFailed('HTTP response authentication is missing or ambiguous.');
        }
        $statement = HttpResponseStatement::parse($documents[0]);
        if (!$statement->matches(
            $audience,
            $requestBinding,
            $requestJti,
            $networkId,
            $instance->serviceId,
            $instance->instanceId,
            $statement->credentialId,
            $raw->status,
            $payload,
        )) {
            throw new AuthenticationFailed('HTTP response statement does not match the response.');
        }
        if ($statement->serviceId->value !== $instance->serviceId->value
            || $statement->instanceId->value !== $instance->instanceId->value) {
            throw new AuthenticationFailed('HTTP response is not from the selected instance.');
        }
        $stored = $this->memberships->find($networkId, $statement->credentialId);
        if ($stored === null) {
            throw new AuthenticationFailed('Responding membership is not trusted.');
        }
        if (
            $stored->credential->serviceId->value !== $instance->serviceId->value
            || $stored->credential->instanceId->value !== $instance->instanceId->value
        ) {
            throw new AuthenticationFailed('Responding membership does not match the instance.');
        }
        try {
            $signature = new Signature(
                new KeyId($stored->credential->publicKeyId->value),
                'RS256',
                $signatures[0],
            );
            (new Rs256SignatureVerifier())->verify(
                new SignedDocument($documents[0], $signature, 1),
                Rs256TrustAnchors::create($stored->credential->publicKeyId, $stored->publicPem),
            );
        } catch (\Throwable $exception) {
            throw new AuthenticationFailed('HTTP response signature is not valid.', 0, $exception);
        }
        $scoped = $this->revocations->observe($stored->credential, $now);
        if ($scoped->networkId->value !== $networkId->value) {
            throw new AuthenticationFailed('Revocation information is not scoped to this network.');
        }
        $assessment = (new MembershipAssessor())->assess(
            $stored->document,
            $this->issuer,
            $networkId,
            $now,
            $scoped->observation,
        );
        if ($assessment->state !== MembershipState::Active) {
            throw new AuthenticationFailed('Responding membership is not active.');
        }

        return $statement;
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<string>
     */
    private function values(array $headers, string $name): array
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
}
