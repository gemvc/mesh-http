<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Binding;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Security\CanonicalBinding;

/**
 * HTTP request CanonicalBinding version 2.
 *
 * Field order from mesh-contracts docs/WIRE.md, then schema_ref (empty when absent)
 * so interpretation metadata cannot be swapped without changing the digest.
 */
final class HttpRequestBinding
{
    public const DOMAIN = 'http';

    /**
     * Ordered CanonicalBinding fields. Length is 8 + 2×query pairs; it is not a fixed-size array.
     *
     * @param array<string, string> $query
     * @return list<string>
     */
    public static function fields(
        string $method,
        string $destination,
        string $path,
        array $query,
        ApplicationPayload $payload,
    ): array {
        if (preg_match('/^(GET|POST|PUT|PATCH|DELETE)$/', $method) !== 1) {
            throw new InvalidContractException('HTTP binding method is not supported.');
        }
        if ($path === '' || $path[0] !== '/' || str_contains($path, '//')) {
            throw new InvalidContractException('HTTP binding path is not canonical.');
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new InvalidContractException('HTTP binding path is not canonical.');
            }
        }
        $names = array_keys($query);
        sort($names, SORT_STRING);
        $fields = [
            $method,
            $destination,
            $path,
            (string) count($query),
        ];
        foreach ($names as $name) {
            if (!isset($query[$name])) {
                throw new InvalidContractException('HTTP query representation is ambiguous.');
            }
            $fields[] = $name;
            $fields[] = $query[$name];
        }
        $fields[] = $payload->sha256();
        $fields[] = $payload->contentType();
        $fields[] = $payload->contentEncoding ?? '';
        $fields[] = $payload->schemaRef ?? '';

        return $fields;
    }

    /**
     * @param array<string, string> $query
     */
    public static function digest(
        string $method,
        string $destination,
        string $path,
        array $query,
        ApplicationPayload $payload,
    ): string {
        $binding = CanonicalBinding::digest(self::DOMAIN, self::fields($method, $destination, $path, $query, $payload));
        CanonicalBinding::assertVersion2($binding);

        return $binding;
    }
}
