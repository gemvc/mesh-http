<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Payload;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;

final class ContentMetadata
{
    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    public static function requestHeaders(ApplicationPayload $payload, array $headers): array
    {
        $out = $headers;
        $out[] = ['Content-Type', $payload->contentType()];
        $out[] = ['Content-Length', (string) $payload->size()];
        if ($payload->contentEncoding !== null) {
            $out[] = ['Content-Encoding', $payload->contentEncoding];
        }
        if ($payload->schemaRef !== null) {
            $out[] = [MeshHttpHeaders::SCHEMA_REF, $payload->schemaRef];
        }

        return $out;
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    public static function payloadFrom(array $headers, string $bytes): ApplicationPayload
    {
        $types = self::values($headers, 'content-type');
        $encodings = self::values($headers, 'content-encoding');
        $lengths = self::values($headers, 'content-length');
        $schemaRefs = self::values($headers, strtolower(MeshHttpHeaders::SCHEMA_REF));
        if (count($types) > 1 || count($encodings) > 1 || count($lengths) > 1 || count($schemaRefs) > 1) {
            throw new InvalidContractException('Content metadata is duplicated.');
        }
        if ($lengths !== [] && $lengths[0] !== (string) strlen($bytes)) {
            throw new InvalidContractException('Content-Length does not match the body.');
        }
        $contentType = $types[0] ?? ApplicationPayload::DEFAULT_MEDIA_TYPE;
        $mediaType = strtolower(trim(explode(';', $contentType, 2)[0]));
        $parameters = [];
        $segments = explode(';', $contentType);
        array_shift($segments);
        foreach ($segments as $segment) {
            $pair = explode('=', trim($segment), 2);
            if (count($pair) !== 2) {
                throw new InvalidContractException('Content-Type cannot be reconstructed.');
            }
            $name = strtolower(trim($pair[0]));
            $value = trim($pair[1]);
            if ($value !== '' && $value[0] === '"') {
                $value = stripcslashes(trim($value, '"'));
            }
            if (isset($parameters[$name])) {
                throw new InvalidContractException('Content-Type parameters are duplicated.');
            }
            $parameters[$name] = $value;
        }

        return new ApplicationPayload(
            $bytes,
            $mediaType,
            $parameters,
            $encodings[0] ?? null,
            $schemaRefs[0] ?? null,
        );
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    public static function withoutPayloadMetadata(array $headers): array
    {
        $kept = [];
        foreach ($headers as $entry) {
            $name = strtolower($entry[0]);
            if ($name === 'content-type' || $name === 'content-encoding' || $name === 'content-length') {
                continue;
            }
            $kept[] = $entry;
        }

        return $kept;
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<string>
     */
    private static function values(array $headers, string $name): array
    {
        $values = [];
        foreach ($headers as $entry) {
            if (strtolower($entry[0]) === $name) {
                $values[] = $entry[1];
            }
        }

        return $values;
    }
}
