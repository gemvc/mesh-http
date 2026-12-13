<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Inbound;

use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;

final class HttpResponseAuthenticator
{
    public function __construct(private readonly LocalWorkload $local)
    {
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    public function sign(
        VerifiedInboundCall $call,
        int $status,
        ApplicationPayload $payload,
        HeaderMap $headers,
    ): array {
        $statement = HttpResponseStatement::fromPayload(
            $call->audience,
            $call->requestBinding,
            $call->requestJti,
            $this->local->credential->networkId,
            $this->local->credential->serviceId,
            $this->local->credential->instanceId,
            $this->local->credential->credentialId,
            $status,
            $payload,
        );
        $json = $statement->canonicalJson();
        $signature = $this->local->signer->sign($json, new KeyId($this->local->credential->publicKeyId->value));
        $out = ContentMetadata::requestHeaders($payload, $headers->entries);
        $out[] = [MeshHttpHeaders::RESPONSE_DOCUMENT, $json];
        $out[] = [MeshHttpHeaders::RESPONSE_SIGNATURE, $signature->detachedJws];

        return $out;
    }
}
