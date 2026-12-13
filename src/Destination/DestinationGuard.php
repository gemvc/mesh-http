<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Destination;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;

/**
 * Destinations come only from trusted instance records. The invoker is not an open proxy.
 */
final class DestinationGuard
{
    public static function requestUrl(InstanceRecord $instance, string $path): string
    {
        $base = self::validatedBase($instance->baseUrl);
        if ($path === '' || $path[0] !== '/') {
            throw new InvalidContractException('Destination path is not canonical.');
        }

        return $base['origin'] . $path;
    }

    public static function assertAllowed(InstanceRecord $instance, TransportPolicy $policy): void
    {
        if (
            $instance->serviceId->value !== $policy->serviceId->value
            || $instance->instanceId->value !== $policy->instanceId->value
        ) {
            throw new TransportException('Destination is not the configured instance.');
        }
        $base = self::validatedBase($instance->baseUrl);
        $configured = self::validatedBase($policy->baseUrl);
        if ($base['origin'] !== $configured['origin']) {
            throw new TransportException('Destination URL does not match local routing configuration.');
        }
        if ($base['scheme'] === 'http' && !$policy->allowPlainHttp) {
            throw new TransportException('Plain HTTP is not authorized for this destination.');
        }
    }

    /**
     * @return array{scheme: string, origin: string}
     */
    public static function validatedBase(string $baseUrl): array
    {
        $parts = parse_url($baseUrl);
        if (!is_array($parts)) {
            throw new TransportException('Destination URL is not a URL.');
        }
        $scheme = $parts['scheme'] ?? '';
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new TransportException('Destination scheme is not supported.');
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new TransportException('Destination URL must not carry userinfo.');
        }
        if (isset($parts['query']) || isset($parts['fragment'])) {
            throw new TransportException('Destination URL must not carry a query or fragment.');
        }
        $host = $parts['host'] ?? '';
        if ($host === '') {
            throw new TransportException('Destination URL needs a host.');
        }
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $path = $parts['path'] ?? '';
        if ($path !== '' && $path !== '/') {
            throw new TransportException('Instance base URL must not include an application path.');
        }
        $origin = $scheme . '://' . self::hostLiteral($host) . $port;

        return ['scheme' => $scheme, 'origin' => $origin];
    }

    private static function hostLiteral(string $host): string
    {
        if (str_contains($host, ':') && !str_starts_with($host, '[')) {
            return '[' . $host . ']';
        }

        return $host;
    }
}
