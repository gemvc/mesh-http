<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use PHPUnit\Framework\TestCase;

/**
 * Real cURL transfers against a local socket. These are not test doubles.
 */
final class ResponseLimitQualificationTest extends TestCase
{
    public function testExactlyOneMebibyteIsAccepted(): void
    {
        $body = $this->transfer(1048576, 1048576, $this->prefix(1048576));

        self::assertSame(1048576, strlen($body));
        self::assertSame(str_repeat('B', 1048576), $body);
    }

    public function testOneExtraByteIsRejectedDuringTransfer(): void
    {
        $observed = $this->rejectedTransfer(1048576, 1048576 + 65536, $this->prefix(1048576 + 65536));

        self::assertFalse($observed['completed']);
        self::assertLessThan(1048576 + 65536, $observed['bytes_written']);
        self::assertStringContainsString('1048576', $observed['message']);
        self::assertStringNotContainsString('5242880', $observed['message']);
    }

    public function testDefaultFiveMebibyteBodyIsAcceptedAndTheNextByteIsRejected(): void
    {
        $body = $this->transfer(null, 5242880, $this->prefix(5242880));
        self::assertSame(5242880, strlen($body));

        $observed = $this->rejectedTransfer(null, 5242880 + 65536, $this->prefix(5242880 + 65536));
        self::assertSame('HTTP response body exceeded 5242880 bytes.', $observed['message']);
        // Linux may copy the 64 KiB tail into the socket buffer after cURL aborts.
        if ($observed['completed']) {
            self::assertSame(5242880 + 65536, $observed['bytes_written']);
        } else {
            self::assertLessThan(5242880 + 65536, $observed['bytes_written']);
        }
    }

    public function testOversizedBodiesAreAbortedWithAndWithoutContentLengthAndWhenChunked(): void
    {
        $withLength = $this->rejectedTransfer(1048576, 1048576 + 65536, $this->prefix(1048576 + 65536));
        $withoutLength = $this->rejectedTransfer(1048576, 1048576 + 65536, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n");
        $chunked = $this->rejectedTransfer(
            1048576,
            1048576 + 65536,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            true,
        );

        self::assertFalse($withLength['completed']);
        self::assertFalse($withoutLength['completed']);
        self::assertFalse($chunked['completed']);
        self::assertSame('HTTP response body exceeded 1048576 bytes.', $withLength['message']);
    }

    public function testOneByteLimitAbortsTheSecondByte(): void
    {
        $body = $this->transfer(1, 1, $this->prefix(1));
        self::assertSame('B', $body);

        $observed = $this->rejectedTransfer(1, 65536, $this->prefix(65536));
        self::assertFalse($observed['completed']);
        self::assertSame('HTTP response body exceeded 1 bytes.', $observed['message']);
    }

    public function testHeaderBoundaryAndInterimBlocks(): void
    {
        $normal = $this->transfer(null, 2, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Ready: yes\r\n\r\n");
        self::assertSame('BB', $normal);

        $exact = $this->headerBlock(CurlHttpTransport::MAX_HEADER_BYTES, 'Z');
        $accepted = $this->transfer(null, 1, $exact);
        self::assertSame('B', $accepted);

        $over = $this->headerBlock(CurlHttpTransport::MAX_HEADER_BYTES + 1, 'Z');
        $rejected = $this->rejectedTransfer(null, 1, $over);
        self::assertSame(
            'HTTP response headers exceeded ' . CurlHttpTransport::MAX_HEADER_BYTES . ' bytes.',
            $rejected['message'],
        );
        self::assertStringNotContainsString('body exceeded', $rejected['message']);

        $interim = "HTTP/1.1 100 Continue\r\nX-Interim: early\r\n\r\n";
        $final = $this->headerBlock(CurlHttpTransport::MAX_HEADER_BYTES - strlen($interim) + 1, 'Z');
        $interimOverflow = $this->rejectedTransfer(null, 1, $interim . $final);
        self::assertStringContainsString('headers exceeded', $interimOverflow['message']);
        self::assertStringNotContainsString('body exceeded', $interimOverflow['message']);
    }

    public function testInterimHeaderIsNotPartOfTheFinalResponse(): void
    {
        $prefix = "HTTP/1.1 100 Continue\r\nX-Interim-Proof: early\r\n\r\n"
            . "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Final-Proof: final\r\n\r\n";
        $root = $this->root();
        $started = $this->start($root, $prefix, 2, false);
        try {
            $raw = (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'http://127.0.0.1:' . $started['port'] . '/doc',
                [],
                '',
                10.0,
                false,
            ));
            $names = array_map(static fn (array $header): string => strtolower($header[0]), $raw->headers);
            self::assertNotContains('x-interim-proof', $names);
            self::assertContains('x-final-proof', $names);
            self::assertSame(200, $raw->status);
            self::assertSame('BB', $raw->body);
        } finally {
            $started['process']->stop();
            $this->wipe($root);
        }
    }

    private function transfer(?int $limit, int $bodyBytes, string $prefix, bool $chunked = false): string
    {
        $root = $this->root();
        $started = $this->start($root, $prefix, $bodyBytes, $chunked);
        try {
            $request = $limit === null
                ? new OutboundHttpRequest('GET', 'http://127.0.0.1:' . $started['port'] . '/doc', [], '', 30.0, false)
                : new OutboundHttpRequest('GET', 'http://127.0.0.1:' . $started['port'] . '/doc', [], '', 30.0, false, null, [], [], $limit);
            $raw = (new CurlHttpTransport())->execute($request);
            $observed = $this->observe($started['result']);
            self::assertTrue($observed['completed']);

            return $raw->body;
        } finally {
            $started['process']->stop();
            $this->wipe($root);
        }
    }

    /**
     * @return array{completed: bool, bytes_written: int, message: string}
     */
    private function rejectedTransfer(?int $limit, int $bodyBytes, string $prefix, bool $chunked = false): array
    {
        $root = $this->root();
        $started = $this->start($root, $prefix, $bodyBytes, $chunked);
        try {
            $request = $limit === null
                ? new OutboundHttpRequest('GET', 'http://127.0.0.1:' . $started['port'] . '/doc', [], '', 30.0, false)
                : new OutboundHttpRequest('GET', 'http://127.0.0.1:' . $started['port'] . '/doc', [], '', 30.0, false, null, [], [], $limit);
            try {
                (new CurlHttpTransport())->execute($request);
                self::fail('oversized transfer returned a response');
            } catch (TransportException $exception) {
                $observed = $this->observe($started['result']);

                return [
                    'completed' => $observed['completed'],
                    'bytes_written' => $observed['bytes_written'],
                    'message' => $exception->getMessage(),
                ];
            }
        } finally {
            $started['process']->stop();
            $this->wipe($root);
        }
    }

    private function prefix(int $bodyBytes): string
    {
        return "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " . $bodyBytes . "\r\nConnection: close\r\n\r\n";
    }

    private function headerBlock(int $target, string $body): string
    {
        $block = "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($body) . "\r\n";
        $index = 0;
        while (true) {
            $room = $target - strlen($block) - 2;
            if ($room === 0) {
                break;
            }
            $line = 'X-N-' . $index . ': ' . str_repeat('v', 64) . "\r\n";
            if (strlen($line) > $room) {
                if ($room < 5) {
                    throw new \RuntimeException('Header fixture cannot pad ' . $room . ' bytes.');
                }
                $block .= 'X:' . str_repeat('a', $room - 4) . "\r\n";
                break;
            }
            $block .= $line;
            $index++;
        }
        $block .= "\r\n";
        if (strlen($block) !== $target) {
            throw new \RuntimeException('Header fixture length is ' . strlen($block) . '.');
        }

        return $block;
    }

    /**
     * @return array{process: TwoNodeHttpProcess, port: int, result: string}
     */
    private function start(string $root, string $prefix, int $bodyBytes, bool $chunked): array
    {
        $port = TwoNodeHttpProcess::allocatePort();
        $prefixPath = $root . '/prefix.http';
        $resultPath = $root . '/result.json';
        file_put_contents($prefixPath, $prefix);
        $process = TwoNodeHttpProcess::startCommand(
            [PHP_BINARY, __DIR__ . '/limit-server.php'],
            $root . '/server.log',
            [
                'GEMVC_LIMIT_PORT' => (string) $port,
                'GEMVC_PREFIX_FILE' => $prefixPath,
                'GEMVC_BODY_BYTES' => (string) $bodyBytes,
                'GEMVC_RESULT_FILE' => $resultPath,
                'GEMVC_CHUNKED' => $chunked ? '1' : '0',
            ],
        );
        $deadline = microtime(true) + 8.0;
        while (microtime(true) < $deadline && !str_contains($process->log(), 'ready')) {
            usleep(20_000);
        }
        if (!str_contains($process->log(), 'ready')) {
            $process->stop();
            $this->wipe($root);
            self::fail('limit server did not start: ' . $process->log());
        }

        return ['process' => $process, 'port' => $port, 'result' => $resultPath];
    }

    /**
     * @return array{completed: bool, bytes_written: int}
     */
    private function observe(string $path): array
    {
        $deadline = microtime(true) + 8.0;
        while (microtime(true) < $deadline) {
            $raw = is_file($path) ? file_get_contents($path) : false;
            if (is_string($raw) && $raw !== '') {
                $decoded = json_decode($raw, true);
                if (
                    is_array($decoded)
                    && is_bool($decoded['completed'] ?? null)
                    && is_int($decoded['bytes_written'] ?? null)
                ) {
                    return [
                        'completed' => $decoded['completed'],
                        'bytes_written' => $decoded['bytes_written'],
                    ];
                }
            }
            usleep(20_000);
        }
        self::fail('limit server did not record the transfer');
    }

    private function root(): string
    {
        $root = sys_get_temp_dir() . '/mesh-http-limit-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);

        return $root;
    }

    private function wipe(string $root): void
    {
        foreach (glob($root . '/*') ?: [] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        if (is_dir($root)) {
            rmdir($root);
        }
    }
}
