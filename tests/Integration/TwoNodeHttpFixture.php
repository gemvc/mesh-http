<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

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
use Gemvc\Mesh\Contracts\Security\AuthorizationPolicy;
use Gemvc\Mesh\Contracts\Security\AuthRequirement;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Identity\LocalWorkload;
use Gemvc\Mesh\Http\Inbound\HttpInboundAuthenticator;
use Gemvc\Mesh\Http\Inbound\HttpResponseAuthenticator;
use Gemvc\Mesh\Http\Invoke\DestinationMembershipIndex;
use Gemvc\Mesh\Http\Invoke\DestinationTrust;
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Tests\Support\EphemeralRsaMaterial;
use Gemvc\Mesh\Http\Tests\Support\GrantAuthorizer;
use Gemvc\Mesh\Identity\Clock\SystemClock;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Identity\Clock\InstantClock;

/**
 * Isolated enrollment artifacts for two live HTTP nodes.
 *
 * @phpstan-type NodeRecord array{
 *     service_id: string,
 *     instance_id: string,
 *     private_pem: string,
 *     public_pem: string,
 *     membership_json: string,
 *     membership_jws: string,
 *     signature_kid: string,
 *     signature_alg: string
 * }
 * @phpstan-type FixtureArray array{
 *     issuer_key_id: string,
 *     issuer_public_pem: string,
 *     network_id: string,
 *     contract_version: string,
 *     nodes: array{ledger: NodeRecord, payment: NodeRecord}
 * }
 */
final class TwoNodeHttpFixture
{
    public const LEDGER = 'ledger';

    public const PAYMENT = 'payment';

    public const CONTRACT_VERSION = 'pay-1';

    /**
     * @return FixtureArray
     */
    public static function enroll(?InstantClock $clock = null): array
    {
        $clock ??= new SystemClock();
        $authority = EphemeralRsaMaterial::generate();
        $ledger = EphemeralRsaMaterial::generate();
        $payment = EphemeralRsaMaterial::generate();
        $issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), $authority->publicPem);
        $directory = new InMemoryMembershipDirectory($issuer);
        $enrollment = new Rs256Enrollment(
            $authority->privateKey(),
            $issuer,
            new GrantAuthorizer(),
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $directory,
            new AbsentRevocation(),
            $clock,
            3600,
        );
        $network = new NetworkId('acme');

        return [
            'issuer_key_id' => $issuer->keyId->value,
            'issuer_public_pem' => $authority->publicPem,
            'network_id' => $network->value,
            'contract_version' => self::CONTRACT_VERSION,
            'nodes' => [
                self::LEDGER => self::enrollNode(
                    $enrollment,
                    $network,
                    new ServiceId(self::LEDGER),
                    new InstanceId('ledger-1'),
                    $ledger,
                ),
                self::PAYMENT => self::enrollNode(
                    $enrollment,
                    $network,
                    new ServiceId(self::PAYMENT),
                    new InstanceId('payment-1'),
                    $payment,
                ),
            ],
        ];
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function write(string $path, array $fixture): void
    {
        $json = json_encode($fixture, JSON_THROW_ON_ERROR);
        if (file_put_contents($path, $json) === false) {
            throw new \RuntimeException('Could not write the mesh HTTP fixture.');
        }
        chmod($path, 0600);
    }

    /**
     * @return FixtureArray
     */
    public static function read(string $path): array
    {
        $raw = file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            throw new \RuntimeException('Mesh HTTP fixture is missing.');
        }
        $decoded = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new \RuntimeException('Mesh HTTP fixture is not a JSON object.');
        }

        return self::validated($decoded);
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function issuer(array $fixture): TrustAnchor
    {
        return Rs256TrustAnchors::create(new KeyId($fixture['issuer_key_id']), $fixture['issuer_public_pem']);
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function directory(array $fixture): InMemoryMembershipDirectory
    {
        $issuer = self::issuer($fixture);
        $directory = new InMemoryMembershipDirectory($issuer);
        foreach ([self::LEDGER, self::PAYMENT] as $name) {
            $node = $fixture['nodes'][$name];
            $credential = CanonicalMembership::decode($node['membership_json']);
            $directory->save(
                $credential,
                new SignedDocument(
                    $node['membership_json'],
                    new Signature(
                        new KeyId($node['signature_kid']),
                        $node['signature_alg'],
                        $node['membership_jws'],
                    ),
                    1,
                ),
                $node['public_pem'],
            );
        }

        return $directory;
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function destinationTrust(
        array $fixture,
        InMemoryMembershipDirectory $directory,
        NetworkRevocationSource $revocations,
    ): DestinationTrust {
        $index = new DestinationMembershipIndex();
        foreach ([self::LEDGER, self::PAYMENT] as $name) {
            $index->remember(CanonicalMembership::decode($fixture['nodes'][$name]['membership_json']));
        }

        return new DestinationTrust($directory, $revocations, self::issuer($fixture), $index);
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function definition(array $fixture, string $node, ?InstantClock $clock = null): ServiceDefinition
    {
        $clock ??= new SystemClock();
        $now = $clock->now();
        $later = self::shift($now, 86400);
        $issuer = self::issuer($fixture);
        $service = new ServiceId($node);
        $endpoints = $node === self::PAYMENT
            ? [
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
            ]
            : [
                new HttpEndpoint(
                    new OperationRef(
                        'Ledger',
                        'echo',
                        new AuthorizationPolicy(AuthRequirement::Workload, ['ledger.echo']),
                        true,
                    ),
                    HttpMethod::Post,
                    '/echo',
                ),
            ];

        return new ServiceDefinition(
            2,
            new NetworkId($fixture['network_id']),
            $service,
            $fixture['contract_version'],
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

    /**
     * @param FixtureArray $fixture
     */
    public static function localWorkload(array $fixture, string $node): LocalWorkload
    {
        $record = $fixture['nodes'][$node];
        $credential = CanonicalMembership::decode($record['membership_json']);
        $private = new RsaPrivateKey($record['private_pem']);

        return new LocalWorkload(
            $credential,
            $private,
            new Rs256Signer($credential->publicKeyId, $private),
            $fixture['contract_version'],
            'mesh://' . $fixture['network_id'],
        );
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function inbound(
        array $fixture,
        string $node,
        ?ReplayGuard $replays = null,
        ?NetworkRevocationSource $revocations = null,
        ?InstantClock $clock = null,
        ?string $audience = null,
    ): HttpInboundAuthenticator {
        $issuer = self::issuer($fixture);
        $directory = self::directory($fixture);
        $clock ??= new SystemClock();
        $definition = self::definition($fixture, $node, $clock);
        $network = new NetworkId($fixture['network_id']);

        return new HttpInboundAuthenticator(
            new Rs256WorkloadAuthenticator(
                $directory,
                $issuer,
                $revocations ?? new AbsentRevocation(),
                $replays ?? new InMemoryReplayGuard(),
            ),
            new WorkloadPermissionEvaluator(),
            $definition,
            $network,
            new ServiceId($node),
            $audience ?? ('mesh://' . $fixture['network_id'] . '/' . $node),
            $clock,
        );
    }

    /**
     * @param FixtureArray $fixture
     */
    public static function responder(array $fixture, string $node): HttpResponseAuthenticator
    {
        return new HttpResponseAuthenticator(self::localWorkload($fixture, $node));
    }

    /**
     * @return NodeRecord
     */
    private static function enrollNode(
        Rs256Enrollment $enrollment,
        NetworkId $network,
        ServiceId $service,
        InstanceId $instance,
        EphemeralRsaMaterial $keys,
    ): array {
        $keyId = MemberKeyId::fromPublicPem($keys->publicPem);
        $challenge = $enrollment->issueChallenge($network, $service, $instance, $keyId);
        $result = $enrollment->enroll(
            new EnrollmentRequest(
                $network,
                $service,
                $instance,
                $keyId,
                new PublicMaterial($keys->publicPem),
                $challenge,
            ),
            (new Rs256Signer($keyId, $keys->privateKey()))->sign($challenge, $keyId),
        );

        return [
            'service_id' => $service->value,
            'instance_id' => $instance->value,
            'private_pem' => $keys->privatePem,
            'public_pem' => $keys->publicPem,
            'membership_json' => $result->document->payloadJson,
            'membership_jws' => $result->document->signature->detachedJws,
            'signature_kid' => $result->document->signature->keyId->value,
            'signature_alg' => $result->document->signature->algorithm,
        ];
    }

    /**
     * @param array<mixed> $decoded
     * @return FixtureArray
     */
    private static function validated(array $decoded): array
    {
        $issuerKeyId = $decoded['issuer_key_id'] ?? null;
        $issuerPublic = $decoded['issuer_public_pem'] ?? null;
        $networkId = $decoded['network_id'] ?? null;
        $contract = $decoded['contract_version'] ?? null;
        $nodes = $decoded['nodes'] ?? null;
        if (
            !is_string($issuerKeyId)
            || !is_string($issuerPublic)
            || !is_string($networkId)
            || !is_string($contract)
            || !is_array($nodes)
        ) {
            throw new \RuntimeException('Mesh HTTP fixture fields are invalid.');
        }
        $ledger = self::validatedNode($nodes[self::LEDGER] ?? null);
        $payment = self::validatedNode($nodes[self::PAYMENT] ?? null);

        return [
            'issuer_key_id' => $issuerKeyId,
            'issuer_public_pem' => $issuerPublic,
            'network_id' => $networkId,
            'contract_version' => $contract,
            'nodes' => [
                self::LEDGER => $ledger,
                self::PAYMENT => $payment,
            ],
        ];
    }

    /**
     * @return NodeRecord
     */
    private static function validatedNode(mixed $node): array
    {
        if (!is_array($node)) {
            throw new \RuntimeException('Mesh HTTP node fixture is invalid.');
        }
        $fields = [
            'service_id',
            'instance_id',
            'private_pem',
            'public_pem',
            'membership_json',
            'membership_jws',
            'signature_kid',
            'signature_alg',
        ];
        $out = [];
        foreach ($fields as $field) {
            $value = $node[$field] ?? null;
            if (!is_string($value) || $value === '') {
                throw new \RuntimeException('Mesh HTTP node fixture field ' . $field . ' is invalid.');
            }
            $out[$field] = $value;
        }

        return $out;
    }

    private static function shift(UtcTimestamp $now, int $seconds): UtcTimestamp
    {
        return UtcTimestamp::parse(
            $now->instant->setTimestamp($now->instant->getTimestamp() + $seconds)->format('Y-m-d\TH:i:s\Z')
        );
    }
}
