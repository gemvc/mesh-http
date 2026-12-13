<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Destination;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;

/**
 * Destinations come only from trusted instance records. The invoker is not an open proxy.
 *
 * IP pins, when configured, constrain the connected address. They do not authenticate
 * the peer. Hostnames, including Docker service names, remain valid without a pin.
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
        if ($base['scheme'] === 'https' && $policy->tlsCaFile !== null && !is_file($policy->tlsCaFile)) {
            throw new TransportException('TLS CA file is not readable.');
        }
        self::assertPinnedHost($base, $policy);
    }

    /**
     * CURLOPT_RESOLVE entries that force the connected address to the operator pin.
     *
     * @return list<string>
     */
    public static function resolvePins(InstanceRecord $instance, TransportPolicy $policy): array
    {
        if ($policy->allowedPeerAddresses === []) {
            return [];
        }
        $base = self::validatedBase($instance->baseUrl);
        $host = $base['host'];
        $port = $base['port'];
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (!in_array($host, $policy->allowedPeerAddresses, true)) {
                throw new TransportException('Literal destination address is not in the local peer address list.');
            }

            return [$host . ':' . $port . ':' . $host];
        }

        return [$host . ':' . $port . ':' . implode(',', $policy->allowedPeerAddresses)];
    }

    /**
     * @return array{scheme: string, origin: string, host: string, port: int}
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
        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        $path = $parts['path'] ?? '';
        if ($path !== '' && $path !== '/') {
            throw new TransportException('Instance base URL must not include an application path.');
        }
        $origin = $scheme . '://' . self::hostLiteral($host) . (isset($parts['port']) ? ':' . $parts['port'] : '');

        return ['scheme' => $scheme, 'origin' => $origin, 'host' => $host, 'port' => $port];
    }

    /**
     * @param array{scheme: string, origin: string, host: string, port: int} $base
     */
    private static function assertPinnedHost(array $base, TransportPolicy $policy): void
    {
        if ($policy->allowedPeerAddresses === []) {
            return;
        }
        if (filter_var($base['host'], FILTER_VALIDATE_IP) === false) {
            return;
        }
        if (!in_array($base['host'], $policy->allowedPeerAddresses, true)) {
            throw new TransportException('Literal destination address is not in the local peer address list.');
        }
    }

    private static function hostLiteral(string $host): string
    {
        if (str_contains($host, ':') && !str_starts_with($host, '[')) {
            return '[' . $host . ']';
        }

        return $host;
    }
}
