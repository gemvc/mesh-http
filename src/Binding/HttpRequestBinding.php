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
     * @param array<string, string> $query
     */
    public static function digest(
        string $method,
        string $destination,
        string $path,
        array $query,
        ApplicationPayload $payload,
    ): string {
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
        $binding = CanonicalBinding::digest(self::DOMAIN, $fields);
        CanonicalBinding::assertVersion2($binding);

        return $binding;
    }
}
