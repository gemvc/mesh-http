<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Destination;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;

/**
 * Destinations come only from trusted instance records. The invoker is not an open proxy.
 *
 * Hosts are classified before a request is sent. A literal address must already be in
 * canonical text and, when pins are configured, in that pin list. DNS names receive
 * exactly one CURLOPT_RESOLVE entry for the hostname and port, with every authorized
 * address in that entry. A second entry for the same hostname and port would replace
 * the first. The option is not applied to a literal, because libcurl does not let it
 * replace an address it has already parsed. Hostnames, including Docker service names,
 * remain valid without a pin.
 *
 * Accepted hosts:
 * - IPv4: four decimal octets, each `0` or `1`–`255` with no leading zero.
 * - IPv6: the exact `inet_ntop` text, no zone id, no embedded dot, no IPv4-mapped prefix.
 * - DNS: at most 253 ASCII characters. Labels are 1–63 characters, separated by dots,
 *   each starting and ending with a letter or digit, with only letters, digits, and
 *   hyphens inside. Single-label Docker names such as `payment` and `mesh-gateway`
 *   are in this class. So are `catalog.mesh.test`, `0.catalog`, and `0xservice`.
 *
 * A host is rejected when every dot-separated label is a decimal/octal integer
 * (`[0-9]+`) or a hexadecimal integer (`0x` or `0X` followed by zero or more hex
 * digits), unless it is already canonical IPv4. That class includes short, octal,
 * hexadecimal, and mixed forms such as `127.1`, `0177.0.0.1`, `0x7f.0.0.1`, and
 * `0x.1`. Rejection happens before resolve entries are built and before any socket
 * is opened.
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
     * One CURLOPT_RESOLVE entry for a DNS destination, or none for a literal.
     *
     * Multiple addresses share that single entry as a comma-separated list.
     * IPv6 addresses in the list are bracketed. libcurl keeps one record per
     * hostname and port, so one entry per address would drop every address
     * except the last.
     *
     * @return list<string>
     */
    public static function resolvePins(InstanceRecord $instance, TransportPolicy $policy): array
    {
        $base = self::validatedBase($instance->baseUrl);
        $pins = self::canonicalPins($policy);
        if ($pins === []) {
            return [];
        }
        if ($base['kind'] !== 'name') {
            self::assertLiteralListed($base['host'], $pins);

            return [];
        }
        $addresses = [];
        foreach ($pins as $pin) {
            $addresses[] = str_contains($pin, ':') ? '[' . $pin . ']' : $pin;
        }

        return [$base['host'] . ':' . $base['port'] . ':' . implode(',', $addresses)];
    }

    /**
     * @return array{scheme: string, origin: string, host: string, port: int, kind: 'ipv4'|'ipv6'|'name'}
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
        $parsedHost = $parts['host'] ?? '';
        if ($parsedHost === '') {
            throw new TransportException('Destination URL needs a host.');
        }
        $classified = self::classifyHost($parsedHost);
        $port = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        $path = $parts['path'] ?? '';
        if ($path !== '' && $path !== '/') {
            throw new TransportException('Instance base URL must not include an application path.');
        }
        $origin = $scheme . '://' . self::hostLiteral($classified['host']) . (isset($parts['port']) ? ':' . $parts['port'] : '');

        return [
            'scheme' => $scheme,
            'origin' => $origin,
            'host' => $classified['host'],
            'port' => $port,
            'kind' => $classified['kind'],
        ];
    }

    /**
     * @param array{scheme: string, origin: string, host: string, port: int, kind: 'ipv4'|'ipv6'|'name'} $base
     */
    private static function assertPinnedHost(array $base, TransportPolicy $policy): void
    {
        $pins = self::canonicalPins($policy);
        if ($pins === [] || $base['kind'] === 'name') {
            return;
        }
        self::assertLiteralListed($base['host'], $pins);
    }

    /**
     * @return list<string>
     */
    private static function canonicalPins(TransportPolicy $policy): array
    {
        $pins = [];
        foreach ($policy->allowedPeerAddresses as $address) {
            $pins[] = self::canonicalLiteral($address);
        }

        return $pins;
    }

    /**
     * @param list<string> $pins
     */
    private static function assertLiteralListed(string $host, array $pins): void
    {
        if (!in_array($host, $pins, true)) {
            throw new TransportException('Literal destination address is not in the local peer address list.');
        }
    }

    /**
     * @return array{kind: 'ipv4'|'ipv6'|'name', host: string}
     */
    private static function classifyHost(string $parsedHost): array
    {
        $bracketed = str_starts_with($parsedHost, '[');
        $host = self::unwrapHost($parsedHost);
        if ($host === '' || str_contains($host, '%') || str_contains($host, "\0") || preg_match('/\s/', $host) === 1) {
            throw new TransportException('Destination host is not canonical.');
        }
        $ipv4 = self::canonicalIpv4($host);
        if ($ipv4 !== null) {
            if ($bracketed) {
                throw new TransportException('Destination host is not canonical.');
            }

            return ['kind' => 'ipv4', 'host' => $ipv4];
        }
        if ($bracketed || str_contains($host, ':')) {
            $ipv6 = self::canonicalIpv6($host);
            if ($ipv6 === null) {
                throw new TransportException('Destination host is not canonical.');
            }

            return ['kind' => 'ipv6', 'host' => $ipv6];
        }
        if (self::isAmbiguousNumeric($host) || !self::isDnsName($host)) {
            throw new TransportException('Destination host is not canonical.');
        }

        return ['kind' => 'name', 'host' => $host];
    }

    private static function unwrapHost(string $parsedHost): string
    {
        if (!str_starts_with($parsedHost, '[') && !str_ends_with($parsedHost, ']')) {
            return $parsedHost;
        }
        if (!str_starts_with($parsedHost, '[') || !str_ends_with($parsedHost, ']') || substr_count($parsedHost, '[') !== 1 || substr_count($parsedHost, ']') !== 1) {
            throw new TransportException('Destination host is not canonical.');
        }

        return substr($parsedHost, 1, -1);
    }

    private static function canonicalLiteral(string $address): string
    {
        if (str_contains($address, '%') || str_contains($address, '[') || str_contains($address, ']')) {
            throw new TransportException('Destination peer address pin is not canonical.');
        }
        $ipv4 = self::canonicalIpv4($address);
        if ($ipv4 !== null) {
            return $ipv4;
        }
        $ipv6 = self::canonicalIpv6($address);
        if ($ipv6 !== null) {
            return $ipv6;
        }

        throw new TransportException('Destination peer address pin is not canonical.');
    }

    private static function canonicalIpv4(string $host): ?string
    {
        if (preg_match('/\A(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\z/', $host) !== 1) {
            return null;
        }
        foreach (explode('.', $host) as $octet) {
            if ((int) $octet > 255) {
                return null;
            }
        }

        return $host;
    }

    private static function canonicalIpv6(string $host): ?string
    {
        if ($host === '' || str_contains($host, '%') || str_contains($host, '.') || preg_match('/\A[0-9A-Fa-f:]+\z/', $host) !== 1) {
            return null;
        }
        $packed = inet_pton($host);
        if (!is_string($packed) || strlen($packed) !== 16) {
            return null;
        }
        if (str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            return null;
        }
        $text = inet_ntop($packed);
        if (!is_string($text) || $text !== $host) {
            return null;
        }

        return $text;
    }

    /**
     * inet_aton component language for the whole host.
     *
     * Each label is a decimal or octal integer, or a hexadecimal integer written
     * with a `0x`/`0X` marker and zero or more hex digits. `0x.1` is in this
     * language. A label that contains any other character keeps the host in the
     * DNS class when the hostname grammar also accepts it.
     */
    private static function isAmbiguousNumeric(string $host): bool
    {
        return preg_match(
            '/\A(?:0[xX][0-9A-Fa-f]*|[0-9]+)(?:\.(?:0[xX][0-9A-Fa-f]*|[0-9]+))*\z/',
            $host,
        ) === 1;
    }

    private static function isDnsName(string $host): bool
    {
        if (strlen($host) > 253) {
            return false;
        }

        return preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z/', $host) === 1;
    }

    private static function hostLiteral(string $host): string
    {
        if (str_contains($host, ':')) {
            return '[' . $host . ']';
        }

        return $host;
    }
}
