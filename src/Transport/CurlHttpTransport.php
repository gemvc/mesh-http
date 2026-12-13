<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Transport;

use Gemvc\Mesh\Contracts\Exception\TransportException;

/**
 * Bounded cURL adapter.
 *
 * gemvc/http-client is not used: it has a JSON-oriented body path, integer-only
 * timeouts, optional TLS disable, no 5 MiB cap, and may inherit proxy environment
 * variables. This adapter sends exact bytes, never follows redirects, never
 * disables TLS verification for HTTPS, and ignores HTTP(S)_PROXY.
 */
final class CurlHttpTransport implements HttpRoundTrip
{
    public const MAX_RESPONSE_BYTES = 5242880;

    public function execute(OutboundHttpRequest $request): RawHttpResponse
    {
        $handle = curl_init($request->url);
        if ($handle === false) {
            throw new TransportException('HTTP client could not start.');
        }
        $method = $request->method;
        if ($method === '') {
            throw new TransportException('HTTP method is empty.');
        }
        $headers = [];
        foreach ($request->headers as $entry) {
            $headers[] = $entry[0] . ': ' . $entry[1];
        }
        $timeout = (int) max(1, ceil($request->deadlineSeconds));
        $connect = (int) max(1, min(5, $timeout));
        $headerBlock = '';
        $body = '';
        $oversize = false;
        curl_setopt_array($handle, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => $request->body,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HEADER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_CONNECTTIMEOUT => $connect,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => 0,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_USERAGENT => 'gemvc-mesh-http/0.1',
            CURLOPT_HEADERFUNCTION => static function ($ch, string $data) use (&$headerBlock): int {
                $headerBlock .= $data;

                return strlen($data);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $data) use (&$body, &$oversize): int {
                if (strlen($body) + strlen($data) > CurlHttpTransport::MAX_RESPONSE_BYTES) {
                    $oversize = true;

                    return 0;
                }
                $body .= $data;

                return strlen($data);
            },
        ]);
        if ($request->resolvePins !== []) {
            curl_setopt($handle, CURLOPT_RESOLVE, $request->resolvePins);
        }
        if ($request->https) {
            curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
            curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 2);
            if ($request->tlsCaFile !== null && $request->tlsCaFile !== '') {
                curl_setopt($handle, CURLOPT_CAINFO, $request->tlsCaFile);
            }
        }
        $raw = curl_exec($handle);
        $errno = curl_errno($handle);
        $error = curl_error($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_HTTP_CODE);
        $peerIp = (string) curl_getinfo($handle, CURLINFO_PRIMARY_IP);
        if ($oversize) {
            throw new TransportException('HTTP response exceeded 5 MiB.');
        }
        if ($raw === false) {
            throw new TransportException('HTTP transport failed: ' . $error, $errno);
        }
        if ($status >= 300 && $status < 400) {
            throw new TransportException('HTTP redirects are not followed.');
        }
        if ($request->allowedPeerAddresses !== [] && $peerIp !== '') {
            if (!in_array($peerIp, $request->allowedPeerAddresses, true)) {
                throw new TransportException('Connected peer address is not in the local address list.');
            }
        }
        if ($status < 100 || $status > 599) {
            throw new TransportException('HTTP transport produced no response.');
        }

        return new RawHttpResponse($status, self::parseHeaders($headerBlock), $body);
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    private static function parseHeaders(string $block): array
    {
        $entries = [];
        foreach (preg_split("/\r\n|\n|\r/", $block) ?: [] as $line) {
            if ($line === '' || str_starts_with($line, 'HTTP/')) {
                continue;
            }
            $parts = explode(':', $line, 2);
            if (count($parts) !== 2) {
                continue;
            }
            $name = trim($parts[0]);
            $value = trim($parts[1]);
            if (preg_match('/^[A-Za-z0-9-]{1,64}$/', $name) !== 1) {
                continue;
            }
            if (preg_match("/[\\r\\n]/", $value) === 1) {
                throw new TransportException('HTTP response header is not safe.');
            }
            $entries[] = [$name, $value];
        }

        return $entries;
    }
}
