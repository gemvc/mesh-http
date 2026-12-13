<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\RouteNotRegisteredException;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Http\Inbound\ReceivedHttpRequest;
use Gemvc\Mesh\Http\Tests\Support\FileReplayGuard;

/**
 * Child PHP built-in server for one mesh node.
 */
final class TwoNodeHttpProcess
{
    /** @var resource|null */
    private mixed $handle;

    /**
     * @param resource $handle
     */
    private function __construct(
        private readonly int $pid,
        mixed $handle,
        private readonly string $logPath,
    ) {
        $this->handle = $handle;
    }

    public static function start(string $node, string $fixturePath, int $port, string $logPath): self
    {
        return self::startRouter(
            __DIR__ . '/node-server.php',
            $port,
            $logPath,
            [
                'GEMVC_MESH_FIXTURE' => $fixturePath,
                'GEMVC_MESH_NODE' => $node,
            ],
        );
    }

    /**
     * @param array<string, string> $extraEnv
     */
    public static function startRouter(string $router, int $port, string $logPath, array $extraEnv = []): self
    {
        return self::startCommand(
            [
                PHP_BINARY,
                '-S',
                '127.0.0.1:' . $port,
                $router,
            ],
            $logPath,
            $extraEnv,
        );
    }

    /**
     * @param list<string> $command
     * @param array<string, string> $extraEnv
     */
    public static function startCommand(array $command, string $logPath, array $extraEnv = []): self
    {
        $env = $extraEnv;
        foreach (['PATH', 'HOME', 'TMPDIR', 'TEMP', 'TMP', 'SYSTEMROOT'] as $name) {
            $value = getenv($name);
            if (is_string($value) && $value !== '') {
                $env[$name] = $value;
            }
        }
        $pipes = [];
        $handle = proc_open(
            $command,
            [
                0 => ['pipe', 'r'],
                1 => ['file', $logPath, 'a'],
                2 => ['file', $logPath, 'a'],
            ],
            $pipes,
            dirname(__DIR__, 2),
            $env,
        );
        if (!is_resource($handle)) {
            throw new \RuntimeException('Could not start the HTTP process.');
        }
        if (isset($pipes[0]) && is_resource($pipes[0])) {
            fclose($pipes[0]);
        }
        $status = proc_get_status($handle);
        $pid = $status['pid'];
        if ($pid < 1) {
            proc_terminate($handle);
            throw new \RuntimeException('HTTP process pid is missing.');
        }

        return new self($pid, $handle, $logPath);
    }

    public static function allocatePort(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($socket === false) {
            throw new \RuntimeException('Could not allocate a loopback port: ' . $errstr);
        }
        $name = stream_socket_get_name($socket, false);
        fclose($socket);
        if (!is_string($name) || preg_match('/:(\d+)$/', $name, $matches) !== 1) {
            throw new \RuntimeException('Could not read the allocated loopback port.');
        }

        return (int) $matches[1];
    }

    public static function waitUntilReady(int $port, float $seconds = 8.0): void
    {
        $deadline = microtime(true) + $seconds;
        $url = 'http://127.0.0.1:' . $port . '/ready';
        while (microtime(true) < $deadline) {
            $handle = curl_init($url);
            if ($handle === false) {
                usleep(50_000);
                continue;
            }
            curl_setopt_array($handle, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CONNECTTIMEOUT => 1,
                CURLOPT_TIMEOUT => 1,
                CURLOPT_PROXY => '',
                CURLOPT_NOPROXY => '*',
            ]);
            $body = curl_exec($handle);
            $status = (int) curl_getinfo($handle, CURLINFO_HTTP_CODE);
            if (is_string($body) && $status === 200 && $body === 'ok') {
                return;
            }
            usleep(50_000);
        }

        throw new \RuntimeException('Mesh HTTP process on port ' . $port . ' did not become ready.');
    }

    public function stop(): void
    {
        if (is_resource($this->handle)) {
            proc_terminate($this->handle, 15);
            $deadline = microtime(true) + 2.0;
            while (microtime(true) < $deadline) {
                $status = proc_get_status($this->handle);
                if ($status['running'] !== true) {
                    break;
                }
                usleep(20_000);
            }
            if (function_exists('posix_kill')) {
                @posix_kill($this->pid, 9);
            }
            proc_close($this->handle);
            $this->handle = null;
        }
    }

    public function log(): string
    {
        $raw = @file_get_contents($this->logPath);

        return is_string($raw) ? $raw : '';
    }

    public static function serve(): void
    {
        ini_set('display_errors', '0');
        $fixturePath = getenv('GEMVC_MESH_FIXTURE');
        $node = getenv('GEMVC_MESH_NODE');
        if (!is_string($fixturePath) || $fixturePath === '' || !is_string($node) || $node === '') {
            self::unsigned(500, 'fixture');

            return;
        }
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        if (!is_string($method) || !is_string($uri)) {
            self::unsigned(400, 'request');

            return;
        }
        $parts = parse_url($uri);
        $path = '/';
        if (is_array($parts) && isset($parts['path']) && $parts['path'] !== '') {
            $path = $parts['path'];
        }
        $query = [];
        if (is_array($parts) && isset($parts['query']) && $parts['query'] !== '') {
            parse_str($parts['query'], $parsed);
            foreach ($parsed as $name => $value) {
                if (is_string($name) && is_string($value)) {
                    $query[$name] = $value;
                }
            }
        }
        if ($method === 'GET' && $path === '/ready') {
            header('Content-Type: text/plain; charset=us-ascii');
            echo 'ok';

            return;
        }
        try {
            $fixture = TwoNodeHttpFixture::read($fixturePath);
            $inbound = TwoNodeHttpFixture::inbound(
                $fixture,
                $node,
                new FileReplayGuard($fixturePath . '.replay-' . $node),
            );
            $responder = TwoNodeHttpFixture::responder($fixture, $node);
            $body = file_get_contents('php://input');
            if (!is_string($body)) {
                $body = '';
            }
            $call = $inbound->authenticate(new ReceivedHttpRequest(
                $method,
                $path,
                $query,
                self::headers(),
                $body,
            ));
            if ($path === '/pay') {
                $status = 422;
                $payload = new ApplicationPayload("\x00\xFF\xFE", 'application/octet-stream');
            } elseif ($path === '/echo') {
                $status = 200;
                $payload = $call->payload;
            } else {
                self::unsigned(404, 'route');

                return;
            }
            $headers = $responder->sign($call, $status, $payload, new HeaderMap([]));
            http_response_code($status);
            foreach ($headers as $entry) {
                $name = strtolower($entry[0]);
                $replace = $name === 'content-type' || $name === 'content-length' || $name === 'content-encoding';
                header($entry[0] . ': ' . $entry[1], $replace);
            }
            echo $payload->bytes;
        } catch (AuthenticationFailed) {
            self::unsigned(401, 'unauthenticated');
        } catch (AuthorizationDenied) {
            self::unsigned(403, 'denied');
        } catch (RouteNotRegisteredException) {
            self::unsigned(404, 'route');
        } catch (\Throwable) {
            self::unsigned(500, 'error');
        }
    }

    /**
     * @return list<array{0: string, 1: string}>
     */
    private static function headers(): array
    {
        $out = [];
        foreach ($_SERVER as $key => $value) {
            if (!is_string($key) || !is_string($value)) {
                continue;
            }
            if ($key === 'CONTENT_TYPE' || $key === 'HTTP_CONTENT_TYPE') {
                if ($key === 'CONTENT_TYPE') {
                    $out[] = ['Content-Type', $value];
                }
                continue;
            }
            if ($key === 'CONTENT_LENGTH' || $key === 'HTTP_CONTENT_LENGTH') {
                if ($key === 'CONTENT_LENGTH') {
                    $out[] = ['Content-Length', $value];
                }
                continue;
            }
            if (!str_starts_with($key, 'HTTP_')) {
                continue;
            }
            $name = strtolower(str_replace('_', '-', substr($key, 5)));
            $out[] = [$name, $value];
        }

        return $out;
    }

    private static function unsigned(int $status, string $body): void
    {
        http_response_code($status);
        header('Content-Type: text/plain; charset=us-ascii');
        echo $body;
    }
}
