<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Headers;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/**
 * Mesh security header presence, uniqueness, size, and grant encoding.
 *
 * Grant payload on the wire is BASE64URL of the canonical JSON octets (no padding).
 * Grant signature is the detached JWS `header..signature`. The statement is compact JWS.
 */
final class MeshSecurityHeaders
{
    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<string>
     */
    public static function values(array $headers, string $name): array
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

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function rejectSpoofedUserHeaders(array $headers): void
    {
        foreach ($headers as $entry) {
            $name = strtolower($entry[0]);
            if (
                $name === 'x-user-id'
                || $name === 'x-user-role'
                || $name === 'x-user-roles'
                || $name === 'x-tenant-id'
                || $name === 'x-forwarded-user'
            ) {
                throw new AuthenticationFailed('Unsigned user identity headers are not accepted.');
            }
        }
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function workloadToken(array $headers): string
    {
        $tokens = self::values($headers, MeshHttpHeaders::WORKLOAD_TOKEN);
        if (count($tokens) !== 1) {
            throw new AuthenticationFailed('Workload proof is missing or ambiguous.');
        }
        self::assertHeaderValue($tokens[0], MeshHttpHeaders::MAX_WORKLOAD_TOKEN_BYTES, 'Workload proof');

        return $tokens[0];
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function hasAnyDelegationHeader(array $headers): bool
    {
        return self::values($headers, MeshHttpHeaders::DELEGATOR_GRANT) !== []
            || self::values($headers, MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE) !== []
            || self::values($headers, MeshHttpHeaders::USER_DELEGATION) !== [];
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function isDelegated(array $headers): bool
    {
        $grants = self::values($headers, MeshHttpHeaders::DELEGATOR_GRANT);
        $signatures = self::values($headers, MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE);
        $statements = self::values($headers, MeshHttpHeaders::USER_DELEGATION);
        $present = count($grants) + count($signatures) + count($statements);
        if ($present === 0) {
            return false;
        }
        if (count($grants) !== 1 || count($signatures) !== 1 || count($statements) !== 1) {
            throw new AuthenticationFailed('Delegation security headers are incomplete or ambiguous.');
        }

        return true;
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    public static function encodeGrant(SignedDocument $document): array
    {
        $encoded = Base64Url::encode($document->payloadJson);
        self::assertHeaderValue($encoded, MeshHttpHeaders::MAX_GRANT_ENCODING_BYTES, 'Delegator grant');
        self::assertHeaderValue($document->signature->detachedJws, MeshHttpHeaders::MAX_GRANT_SIGNATURE_BYTES, 'Delegator grant signature');

        return [
            [MeshHttpHeaders::DELEGATOR_GRANT, $encoded],
            [MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE, $document->signature->detachedJws],
        ];
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function decodeGrant(array $headers): SignedDocument
    {
        $grants = self::values($headers, MeshHttpHeaders::DELEGATOR_GRANT);
        $signatures = self::values($headers, MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE);
        if (count($grants) !== 1 || count($signatures) !== 1) {
            throw new AuthenticationFailed('Delegator grant is missing or ambiguous.');
        }
        self::assertHeaderValue($grants[0], MeshHttpHeaders::MAX_GRANT_ENCODING_BYTES, 'Delegator grant');
        self::assertHeaderValue($signatures[0], MeshHttpHeaders::MAX_GRANT_SIGNATURE_BYTES, 'Delegator grant signature');
        try {
            $payload = Base64Url::decode($grants[0]);
        } catch (\InvalidArgumentException $exception) {
            throw new AuthenticationFailed('Delegator grant encoding is not accepted.', 0, $exception);
        }
        try {
            $headerJson = self::detachedHeaderJson($signatures[0]);
            $header = json_decode($headerJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (\InvalidArgumentException|\JsonException $exception) {
            throw new AuthenticationFailed('Delegator grant signature is not accepted.', 0, $exception);
        }
        if (!is_array($header) || !isset($header['kid']) || !is_string($header['kid']) || $header['kid'] === '') {
            throw new AuthenticationFailed('Delegator grant signature is not accepted.');
        }
        try {
            return new SignedDocument(
                $payload,
                new Signature(new KeyId($header['kid']), Rs256::NAME, $signatures[0]),
                1,
            );
        } catch (\Gemvc\Mesh\Contracts\Exception\InvalidContractException $exception) {
            throw new AuthenticationFailed('Delegator grant is not accepted.', 0, $exception);
        }
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function statement(array $headers): string
    {
        $statements = self::values($headers, MeshHttpHeaders::USER_DELEGATION);
        if (count($statements) !== 1) {
            throw new AuthenticationFailed('User delegation statement is missing or ambiguous.');
        }
        self::assertHeaderValue($statements[0], MeshHttpHeaders::MAX_USER_DELEGATION_BYTES, 'User delegation statement');

        return $statements[0];
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    public static function stripSecurity(array $headers): array
    {
        $names = [
            strtolower(MeshHttpHeaders::WORKLOAD_TOKEN),
            strtolower(MeshHttpHeaders::RESPONSE_DOCUMENT),
            strtolower(MeshHttpHeaders::RESPONSE_SIGNATURE),
            strtolower(MeshHttpHeaders::SCHEMA_REF),
            strtolower(MeshHttpHeaders::DELEGATOR_GRANT),
            strtolower(MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE),
            strtolower(MeshHttpHeaders::USER_DELEGATION),
            'connection',
            'keep-alive',
            'transfer-encoding',
            'te',
            'trailer',
            'upgrade',
            'proxy-authorization',
            'proxy-authenticate',
        ];
        $kept = [];
        foreach ($headers as $entry) {
            if (in_array(strtolower($entry[0]), $names, true)) {
                continue;
            }
            $kept[] = $entry;
        }

        return $kept;
    }

    public static function assertWorkloadScheme(string $token): void
    {
        if ($token === '' || str_contains($token, "\r") || str_contains($token, "\n")) {
            throw new AuthenticationFailed('Workload proof is not accepted.');
        }
    }

    private static function assertHeaderValue(string $value, int $maxBytes, string $label): void
    {
        if ($value === '' || strlen($value) > $maxBytes || str_contains($value, "\r") || str_contains($value, "\n")) {
            throw new AuthenticationFailed($label . ' is missing, oversized, or malformed.');
        }
    }

    private static function detachedHeaderJson(string $detachedJws): string
    {
        $parts = explode('..', $detachedJws, 2);
        if (count($parts) !== 2) {
            throw new \InvalidArgumentException('Detached JWS is invalid.');
        }

        return Base64Url::decode($parts[0]);
    }
}
