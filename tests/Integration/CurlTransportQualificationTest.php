<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use PHPUnit\Framework\TestCase;

final class CurlTransportQualificationTest extends TestCase
{
    public function testPayloadTypesAndEmptyBytesArePreserved(): void
    {
        $server = $this->startRaw();
        try {
            $transport = new CurlHttpTransport();
            $cases = [
                ['{"k":"v"}', 'application/json', []],
                ["user:\n  name: ali\n", 'application/toon', []],
                ['<root/>', 'application/xml', []],
                ['hello', 'text/plain', ['charset' => 'UTF-8']],
                ['', 'application/octet-stream', []],
                ["\x00\xFF\xFE", 'application/octet-stream', []],
            ];
            foreach ($cases as [$bytes, $type, $parameters]) {
                $payload = new ApplicationPayload($bytes, $type, $parameters);
                $raw = $transport->execute(new OutboundHttpRequest(
                    'POST',
                    $server['url'] . '/echo',
                    ContentMetadata::requestHeaders($payload, []),
                    $payload->bytes,
                    5.0,
                    false,
                ));
                $back = ContentMetadata::payloadFrom($raw->headers, $raw->body);
                self::assertSame($payload->bytes, $back->bytes, $type);
                self::assertSame($payload->contentType(), $back->contentType(), $type);
            }
            $this->assertMultipartThroughRawSocket();
        } finally {
            $server['process']->stop();
            $this->wipe($server['root']);
        }
    }

    public function testRedirectsAreRejectedAndProxyEnvironmentIsIgnored(): void
    {
        $server = $this->startRaw();
        try {
            $transport = new CurlHttpTransport();
            putenv('HTTP_PROXY=http://127.0.0.1:9');
            putenv('HTTPS_PROXY=http://127.0.0.1:9');
            putenv('http_proxy=http://127.0.0.1:9');
            putenv('https_proxy=http://127.0.0.1:9');
            $ok = $transport->execute(new OutboundHttpRequest(
                'GET',
                $server['url'] . '/ready',
                [],
                '',
                5.0,
                false,
            ));
            self::assertSame(200, $ok->status);
            self::assertSame('ok', $ok->body);
            $this->expectException(TransportException::class);
            $transport->execute(new OutboundHttpRequest(
                'GET',
                $server['url'] . '/redirect',
                [['X-Gemvc-Workload-Token', 'must-not-follow']],
                '',
                5.0,
                false,
            ));
        } finally {
            putenv('HTTP_PROXY');
            putenv('HTTPS_PROXY');
            putenv('http_proxy');
            putenv('https_proxy');
            $server['process']->stop();
            $this->wipe($server['root']);
        }
    }

    public function testOversizedResponseIsRejectedWithoutUnboundedBuffering(): void
    {
        $server = $this->startRaw();
        try {
            $before = memory_get_peak_usage(true);
            $this->expectException(TransportException::class);
            try {
                (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                    'GET',
                    $server['url'] . '/huge',
                    [],
                    '',
                    10.0,
                    false,
                ));
            } finally {
                $after = memory_get_peak_usage(true);
                self::assertLessThan(20 * 1024 * 1024, $after - $before);
            }
        } finally {
            $server['process']->stop();
            $this->wipe($server['root']);
        }
    }

    public function testOverallDeadlineExpiresOnASlowServer(): void
    {
        $server = $this->startRaw();
        try {
            $this->expectException(TransportException::class);
            (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                $server['url'] . '/slow',
                [],
                '',
                1.0,
                false,
            ));
        } finally {
            $server['process']->stop();
            $this->wipe($server['root']);
        }
    }

    public function testConnectTimeoutIsATransportException(): void
    {
        $this->expectException(TransportException::class);
        (new CurlHttpTransport())->execute(new OutboundHttpRequest(
            'GET',
            'http://192.0.2.1:81/ready',
            [],
            '',
            1.0,
            false,
        ));
    }

    public function testConnectionFailureIsATransportException(): void
    {
        $this->expectException(TransportException::class);
        (new CurlHttpTransport())->execute(new OutboundHttpRequest(
            'GET',
            'http://127.0.0.1:1/ready',
            [],
            '',
            1.0,
            false,
        ));
    }

    public function testRequestLimitIsEnforcedByTheInvocationContract(): void
    {
        $this->expectException(InvalidContractException::class);
        new InvocationRequest(
            new LogicalRoute(new ServiceId('payment'), 'Invoice', 'pay', HttpMethod::Post),
            new HeaderMap([]),
            [],
            new ApplicationPayload(str_repeat('A', 1048577)),
            5.0,
            null,
            null,
        );
    }

    private function assertMultipartThroughRawSocket(): void
    {
        $root = sys_get_temp_dir() . '/mesh-http-echo-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $port = TwoNodeHttpProcess::allocatePort();
        $process = TwoNodeHttpProcess::startCommand(
            [PHP_BINARY, __DIR__ . '/http-echo.php'],
            $root . '/echo.log',
            ['GEMVC_ECHO_PORT' => (string) $port],
        );
        try {
            $deadline = microtime(true) + 8.0;
            while (microtime(true) < $deadline && !str_contains($process->log(), 'ready')) {
                usleep(50_000);
            }
            $payload = new ApplicationPayload(
                "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--b--",
                'multipart/form-data',
                ['boundary' => 'b'],
            );
            $raw = (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'POST',
                'http://127.0.0.1:' . $port . '/echo',
                ContentMetadata::requestHeaders($payload, []),
                $payload->bytes,
                5.0,
                false,
            ));
            $back = ContentMetadata::payloadFrom($raw->headers, $raw->body);
            self::assertSame($payload->bytes, $back->bytes);
            self::assertSame($payload->contentType(), $back->contentType());
        } finally {
            $process->stop();
            $this->wipe($root);
        }
    }

    /**
     * @return array{process: TwoNodeHttpProcess, url: string, root: string}
     */
    private function startRaw(): array
    {
        $root = sys_get_temp_dir() . '/mesh-http-raw-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $port = TwoNodeHttpProcess::allocatePort();
        $process = TwoNodeHttpProcess::startRouter(
            __DIR__ . '/raw-http-server.php',
            $port,
            $root . '/server.log',
        );
        TwoNodeHttpProcess::waitUntilReady($port);

        return ['process' => $process, 'url' => 'http://127.0.0.1:' . $port, 'root' => $root];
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
