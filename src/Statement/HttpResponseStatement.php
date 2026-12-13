<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Statement;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Security\CanonicalBinding;
use Gemvc\Mesh\Contracts\Support\Identifier;

/**
 * Detached JSON signed by the responding member over one HTTP response.
 *
 * A request workload proof does not authenticate the response. Plain HTTP
 * still does not encrypt these bytes.
 */
final readonly class HttpResponseStatement
{
    private function __construct(
        public string $audience,
        public string $requestBinding,
        public string $requestJti,
        public NetworkId $networkId,
        public ServiceId $serviceId,
        public InstanceId $instanceId,
        public CredentialId $credentialId,
        public int $status,
        public string $digest,
        public string $contentType,
        public ?string $contentEncoding,
        public ?string $schemaRef,
    ) {
        if ($audience === '' || strlen($audience) > 256) {
            throw new InvalidContractException('Response audience must be 1 to 256 characters.');
        }
        CanonicalBinding::assertVersion2($requestBinding);
        if (preg_match('/^[A-Za-z0-9_-]{16,128}$/', $requestJti) !== 1) {
            throw new InvalidContractException('Response request nonce is invalid.');
        }
        Identifier::assert($networkId->value, 'Network id');
        if ($status < 100 || $status > 599) {
            throw new InvalidContractException('HTTP status must be between 100 and 599.');
        }
        if (preg_match('/^[a-f0-9]{64}$/', $digest) !== 1) {
            throw new InvalidContractException('Response digest must be SHA-256 hex.');
        }
    }

    public static function fromPayload(
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        CredentialId $credentialId,
        int $status,
        ApplicationPayload $payload,
    ): self {
        return new self(
            $audience,
            $requestBinding,
            $requestJti,
            $networkId,
            $serviceId,
            $instanceId,
            $credentialId,
            $status,
            $payload->sha256(),
            $payload->contentType(),
            $payload->contentEncoding,
            $payload->schemaRef,
        );
    }

    public function canonicalJson(): string
    {
        return json_encode([
            'audience' => $this->audience,
            'content_encoding' => $this->contentEncoding,
            'content_type' => $this->contentType,
            'credential_id' => $this->credentialId->value,
            'digest' => $this->digest,
            'instance_id' => $this->instanceId->value,
            'network_id' => $this->networkId->value,
            'request_binding' => $this->requestBinding,
            'request_jti' => $this->requestJti,
            'schema_ref' => $this->schemaRef,
            'service_id' => $this->serviceId->value,
            'status' => $this->status,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    public function matches(
        string $audience,
        string $requestBinding,
        string $requestJti,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        CredentialId $credentialId,
        int $status,
        ApplicationPayload $payload,
    ): bool {
        return hash_equals($this->audience, $audience)
            && hash_equals($this->requestBinding, $requestBinding)
            && hash_equals($this->requestJti, $requestJti)
            && $this->networkId->value === $networkId->value
            && $this->serviceId->value === $serviceId->value
            && $this->instanceId->value === $instanceId->value
            && $this->credentialId->value === $credentialId->value
            && $this->status === $status
            && hash_equals($this->digest, $payload->sha256())
            && hash_equals($this->contentType, $payload->contentType())
            && $this->contentEncoding === $payload->contentEncoding
            && $this->schemaRef === $payload->schemaRef;
    }

    public static function parse(string $json): self
    {
        try {
            $decoded = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new AuthenticationFailed('HTTP response statement is not JSON.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new AuthenticationFailed('HTTP response statement is not JSON.');
        }
        $names = array_keys($decoded);
        sort($names);
        $expected = [
            'audience',
            'content_encoding',
            'content_type',
            'credential_id',
            'digest',
            'instance_id',
            'network_id',
            'request_binding',
            'request_jti',
            'schema_ref',
            'service_id',
            'status',
        ];
        if ($names !== $expected) {
            throw new AuthenticationFailed('HTTP response statement keys are not the defined set.');
        }

        try {
            return new self(
                self::stringField($decoded, 'audience'),
                self::stringField($decoded, 'request_binding'),
                self::stringField($decoded, 'request_jti'),
                new NetworkId(self::stringField($decoded, 'network_id')),
                new ServiceId(self::stringField($decoded, 'service_id')),
                new InstanceId(self::stringField($decoded, 'instance_id')),
                new CredentialId(self::stringField($decoded, 'credential_id')),
                self::statusField($decoded),
                self::stringField($decoded, 'digest'),
                self::stringField($decoded, 'content_type'),
                self::nullableString($decoded, 'content_encoding'),
                self::nullableString($decoded, 'schema_ref'),
            );
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('HTTP response statement is invalid.', 0, $exception);
        }
    }

    /**
     * @param array<mixed> $decoded
     */
    private static function stringField(array $decoded, string $name): string
    {
        $value = $decoded[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('HTTP response statement field ' . $name . ' is invalid.');
        }

        return $value;
    }

    /**
     * @param array<mixed> $decoded
     */
    private static function nullableString(array $decoded, string $name): ?string
    {
        $value = $decoded[$name] ?? null;
        if ($value === null) {
            return null;
        }
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('HTTP response statement field ' . $name . ' is invalid.');
        }

        return $value;
    }

    /**
     * @param array<mixed> $decoded
     */
    private static function statusField(array $decoded): int
    {
        $value = $decoded['status'] ?? null;
        if (!is_int($value)) {
            throw new AuthenticationFailed('HTTP response statement status is invalid.');
        }

        return $value;
    }
}
