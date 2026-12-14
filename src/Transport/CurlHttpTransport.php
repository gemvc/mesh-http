<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Transport;

use Gemvc\Mesh\Contracts\Exception\TransportException;

/**
 * Bounded cURL adapter.
 *
 * gemvc/http-client is not used: it has a JSON-oriented body path, integer-only
 * timeouts, optional TLS disable, no response-body cap, and may inherit proxy
 * environment variables. This adapter sends exact bytes, never follows redirects,
 * never disables TLS verification for HTTPS, and ignores HTTP(S)_PROXY.
 *
 * The default body cap is 5 MiB. A request may set a lower cap. Response headers
 * are capped at 64 KiB in total, including status lines, interim blocks, and trailers
 * delivered to the header callback. Discarding an interim block does not reset that
 * counter. A header block that previously fit only because there was no aggregate
 * cap is now rejected.
 *
 * {@see RawHttpResponse} carries the final response status and that response's
 * header fields. Informational blocks and trailers stay out of that list.
 */
final class CurlHttpTransport implements HttpRoundTrip
{
    public const MAX_RESPONSE_BYTES = OutboundHttpRequest::MAX_RESPONSE_BYTES;

    public const MAX_HEADER_BYTES = 65536;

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
        $headerOverflow = false;
        $bodyOverflow = false;
        $bodyLimit = $request->maxResponseBytes;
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
            CURLOPT_HEADERFUNCTION => static function ($ch, string $data) use (&$headerBlock, &$headerOverflow): int {
                if (strlen($headerBlock) + strlen($data) > CurlHttpTransport::MAX_HEADER_BYTES) {
                    $headerOverflow = true;

                    return 0;
                }
                $headerBlock .= $data;

                return strlen($data);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $data) use (&$body, &$bodyOverflow, $bodyLimit): int {
                if (strlen($body) + strlen($data) > $bodyLimit) {
                    $bodyOverflow = true;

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
        if ($headerOverflow) {
            throw new TransportException('HTTP response headers exceeded ' . self::MAX_HEADER_BYTES . ' bytes.');
        }
        if ($bodyOverflow) {
            throw new TransportException('HTTP response body exceeded ' . $bodyLimit . ' bytes.');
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

        return new RawHttpResponse($status, self::finalHeaders($headerBlock, $status), $body);
    }

    /**
     * Header fields of the final response only. Informational blocks and trailers
     * are not copied. Duplicate final fields are preserved.
     *
     * @return list<array{0: string, 1: string}>
     */
    private static function finalHeaders(string $block, int $transportStatus): array
    {
        if ($transportStatus === 101) {
            throw new TransportException('HTTP protocol switching is not supported.');
        }
        $status = null;
        $fields = [];
        $open = false;
        $finalStatus = null;
        $finalFields = null;
        foreach (self::headerLines($block) as $line) {
            if ($line === '') {
                if (!$open) {
                    continue;
                }
                if ($status >= 200) {
                    if ($finalFields !== null) {
                        throw new TransportException('HTTP response header sequence is ambiguous.');
                    }
                    $finalStatus = $status;
                    $finalFields = $fields;
                }
                $open = false;
                $status = null;
                $fields = [];
                continue;
            }
            $code = self::statusCode($line);
            if ($code !== null) {
                if ($open || $finalFields !== null) {
                    throw new TransportException('HTTP response header sequence is ambiguous.');
                }
                if ($code === 101) {
                    throw new TransportException('HTTP protocol switching is not supported.');
                }
                $open = true;
                $status = $code;
                $fields = [];
                continue;
            }
            if (!$open) {
                if ($finalFields === null) {
                    throw new TransportException('HTTP response header block is malformed.');
                }
                continue;
            }
            $fields[] = self::headerField($line);
        }
        if ($open || $finalFields === null || $finalStatus === null) {
            throw new TransportException('HTTP response header block is malformed.');
        }
        if ($finalStatus !== $transportStatus) {
            throw new TransportException('HTTP response status does not match the transport status.');
        }

        return $finalFields;
    }

    /**
     * @return list<string>
     */
    private static function headerLines(string $block): array
    {
        $lines = [];
        $length = strlen($block);
        $start = 0;
        while ($start < $length) {
            $breakAt = $length;
            $breakLength = 0;
            for ($index = $start; $index < $length; $index++) {
                $byte = $block[$index];
                if ($byte === "\r") {
                    $breakAt = $index;
                    $breakLength = ($index + 1 < $length && $block[$index + 1] === "\n") ? 2 : 1;
                    break;
                }
                if ($byte === "\n") {
                    $breakAt = $index;
                    $breakLength = 1;
                    break;
                }
            }
            $lines[] = substr($block, $start, $breakAt - $start);
            if ($breakLength === 0) {
                break;
            }
            $start = $breakAt + $breakLength;
        }

        return $lines;
    }

    private static function statusCode(string $line): ?int
    {
        if (preg_match('/\AHTTP\/\d+(?:\.\d+)? ([0-9]{3})(?: |\z)/', $line, $matches) !== 1) {
            return null;
        }
        $code = (int) $matches[1];
        if ($code < 100 || $code > 599) {
            throw new TransportException('HTTP response header block is malformed.');
        }

        return $code;
    }

    /**
     * @return array{0: string, 1: string}
     */
    private static function headerField(string $line): array
    {
        if ($line === '' || $line[0] === ' ' || $line[0] === "\t") {
            throw new TransportException('HTTP response header block is malformed.');
        }
        $parts = explode(':', $line, 2);
        if (count($parts) !== 2) {
            throw new TransportException('HTTP response header block is malformed.');
        }
        $name = $parts[0];
        if ($name !== trim($name) || preg_match('/\A[A-Za-z0-9-]{1,64}\z/', $name) !== 1) {
            throw new TransportException('HTTP response header block is malformed.');
        }
        $value = trim($parts[1]);
        if (preg_match("/[\\r\\n]/", $value) === 1) {
            throw new TransportException('HTTP response header is not safe.');
        }

        return [$name, $value];
    }
}
