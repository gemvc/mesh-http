<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use PHPUnit\Framework\TestCase;

final class HttpsQualificationTest extends TestCase
{
    public function testTrustedCertificateWithMatchingHostnameSucceeds(): void
    {
        $fixture = $this->tlsFixture('mesh-http.test');
        try {
            $raw = (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'https://mesh-http.test:' . $fixture['port'] . '/',
                [],
                '',
                5.0,
                true,
                $fixture['ca'],
                ['127.0.0.1'],
                ['mesh-http.test:' . $fixture['port'] . ':127.0.0.1'],
            ));
            self::assertSame(200, $raw->status);
            self::assertSame('ok', $raw->body);
        } finally {
            $fixture['process']->stop();
            $this->wipe($fixture['root']);
        }
    }

    public function testUntrustedCertificateFails(): void
    {
        $fixture = $this->tlsFixture('mesh-http.test');
        $other = $this->makeCa($fixture['root'] . '/other', 'other.test');
        try {
            $this->expectException(TransportException::class);
            (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'https://mesh-http.test:' . $fixture['port'] . '/',
                [],
                '',
                5.0,
                true,
                $other['ca'],
                ['127.0.0.1'],
                ['mesh-http.test:' . $fixture['port'] . ':127.0.0.1'],
            ));
        } finally {
            $fixture['process']->stop();
            $this->wipe($fixture['root']);
        }
    }

    public function testHostnameMismatchFails(): void
    {
        $fixture = $this->tlsFixture('other.test');
        try {
            $this->expectException(TransportException::class);
            (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'https://mesh-http.test:' . $fixture['port'] . '/',
                [],
                '',
                5.0,
                true,
                $fixture['ca'],
                ['127.0.0.1'],
                ['mesh-http.test:' . $fixture['port'] . ':127.0.0.1'],
            ));
        } finally {
            $fixture['process']->stop();
            $this->wipe($fixture['root']);
        }
    }

    public function testRedirectsAreRejectedSoCredentialsAreNotForwarded(): void
    {
        $fixture = $this->tlsFixture('mesh-http.test', 'redirect');
        try {
            $this->expectException(TransportException::class);
            (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'https://mesh-http.test:' . $fixture['port'] . '/',
                [['X-Gemvc-Workload-Token', 'must-not-follow']],
                '',
                5.0,
                true,
                $fixture['ca'],
                ['127.0.0.1'],
                ['mesh-http.test:' . $fixture['port'] . ':127.0.0.1'],
            ));
        } finally {
            $fixture['process']->stop();
            $this->wipe($fixture['root']);
        }
    }

    /**
     * @return array{process: TwoNodeHttpProcess, port: int, ca: string, root: string}
     */
    private function tlsFixture(string $hostname, string $mode = 'ok'): array
    {
        $root = sys_get_temp_dir() . '/mesh-http-tls-' . bin2hex(random_bytes(8));
        mkdir($root, 0700);
        $keys = $this->makeCa($root, $hostname);
        $port = TwoNodeHttpProcess::allocatePort();
        $log = $root . '/tls.log';
        $process = TwoNodeHttpProcess::startCommand(
            [PHP_BINARY, __DIR__ . '/tls-server.php'],
            $log,
            [
                'GEMVC_TLS_CERT' => $keys['cert'],
                'GEMVC_TLS_KEY' => $keys['key'],
                'GEMVC_TLS_PORT' => (string) $port,
                'GEMVC_TLS_MODE' => $mode,
            ],
        );
        $deadline = microtime(true) + 8.0;
        $ready = false;
        while (microtime(true) < $deadline) {
            $text = $process->log();
            if (str_contains($text, 'ready')) {
                $ready = true;
                break;
            }
            usleep(50_000);
        }
        if (!$ready) {
            $process->stop();
            self::fail('TLS fixture did not start: ' . $process->log());
        }

        return ['process' => $process, 'port' => $port, 'ca' => $keys['ca'], 'root' => $root];
    }

    /**
     * @return array{ca: string, cert: string, key: string}
     */
    private function makeCa(string $dir, string $hostname): array
    {
        if (!is_dir($dir)) {
            mkdir($dir, 0700);
        }
        $caKey = $dir . '/ca.key';
        $caCrt = $dir . '/ca.crt';
        $serverKey = $dir . '/server.key';
        $csr = $dir . '/server.csr';
        $serverCrt = $dir . '/server.crt';
        $ext = $dir . '/san.cnf';
        file_put_contents($ext, "subjectAltName=DNS:" . $hostname . "\n");
        $this->openssl(['genrsa', '-out', $caKey, '2048']);
        $this->openssl(['req', '-x509', '-new', '-nodes', '-key', $caKey, '-sha256', '-days', '1', '-out', $caCrt, '-subj', '/CN=mesh-http-test-ca']);
        $this->openssl(['genrsa', '-out', $serverKey, '2048']);
        $this->openssl(['req', '-new', '-key', $serverKey, '-out', $csr, '-subj', '/CN=' . $hostname]);
        $this->openssl(['x509', '-req', '-in', $csr, '-CA', $caCrt, '-CAkey', $caKey, '-CAcreateserial', '-out', $serverCrt, '-days', '1', '-sha256', '-extfile', $ext]);

        return ['ca' => $caCrt, 'cert' => $serverCrt, 'key' => $serverKey];
    }

    /**
     * @param list<string> $args
     */
    private function openssl(array $args): void
    {
        $cmd = array_merge(['openssl'], $args);
        $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            self::fail('openssl could not start.');
        }
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        if ($code !== 0) {
            self::fail('openssl failed: ' . (is_string($err) ? $err : ''));
        }
    }

    private function wipe(string $root): void
    {
        $files = glob($root . '/*') ?: [];
        $nested = glob($root . '/*/*') ?: [];
        foreach (array_merge($nested, $files) as $file) {
            if (is_file($file)) {
                $size = filesize($file);
                if (is_int($size) && $size > 0) {
                    file_put_contents($file, str_repeat("\0", $size));
                }
                unlink($file);
            }
        }
        foreach (glob($root . '/*') ?: [] as $dir) {
            if (is_dir($dir)) {
                rmdir($dir);
            }
        }
        if (is_dir($root)) {
            rmdir($root);
        }
    }
}
