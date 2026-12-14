<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Integration;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Payload\ContentMetadata;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Tests\Support\FixedClock;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Http\Transport\RawHttpResponse;
use PHPUnit\Framework\TestCase;

/**
 * Real cURL transfers. Response authentication uses {@see HttpResponseVerifier}.
 *
 * @phpstan-import-type FixtureArray from TwoNodeHttpFixture
 */
final class HeaderIsolationQualificationTest extends TestCase
{
    public function testNormalFinalResponseKeepsItsHeaders(): void
    {
        $raw = $this->fetch("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Ready: yes\r\n\r\n", 2);

        self::assertSame(200, $raw->status);
        self::assertSame('BB', $raw->body);
        self::assertSame(['content-length', 'x-ready'], $this->names($raw));
    }

    public function testInformationalBlocksStayOutOfTheFinalHeaders(): void
    {
        $one = $this->fetch(
            "HTTP/1.1 100 Continue\r\nContent-Length: 999999\r\nX-Interim: early\r\n\r\n"
            . "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Final: yes\r\n\r\n",
            2,
        );
        self::assertSame(200, $one->status);
        self::assertSame(['2'], $this->values($one, 'Content-Length'));
        self::assertSame(['content-length', 'x-final'], $this->names($one));

        $many = $this->fetch(
            "HTTP/1.1 100 Continue\r\nX-First: a\r\n\r\n"
            . "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
            . "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Final: yes\r\n\r\n",
            2,
        );
        self::assertSame(200, $many->status);
        self::assertSame(['content-length', 'x-final'], $this->names($many));
    }

    public function testInterimOnlyProofFailsAuthentication(): void
    {
        $raw = $this->fetch(
            "HTTP/1.1 100 Continue\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": interim-only-document\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": interim-only-proof\r\n"
            . "\r\n"
            . "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n",
            2,
        );
        self::assertSame(200, $raw->status);
        self::assertSame('BB', $raw->body);
        $joined = $this->joined($raw);
        self::assertStringNotContainsString('interim-only-document', $joined);
        self::assertStringNotContainsString('interim-only-proof', $joined);
        $message = $this->authenticationFailure($raw, new ApplicationPayload('BB', 'text/plain'));
        self::assertStringNotContainsString('interim-only-proof', $message);
        self::assertStringNotContainsString('interim-only-document', $message);
    }

    public function testTrailerOnlyProofFailsAuthentication(): void
    {
        $raw = $this->fetch(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            . "2\r\nBB\r\n0\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": trailer-only-document\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": trailer-only-proof\r\n"
            . "\r\n",
            0,
        );
        self::assertSame(200, $raw->status);
        self::assertSame('BB', $raw->body);
        $joined = $this->joined($raw);
        self::assertStringNotContainsString('trailer-only-document', $joined);
        self::assertStringNotContainsString('trailer-only-proof', $joined);
        $message = $this->authenticationFailure($raw, new ApplicationPayload('BB', 'text/plain'));
        self::assertStringNotContainsString('trailer-only-proof', $message);
    }

    public function testFinalProofAuthenticatesWhenInformationalHeadersAreBenignNoise(): void
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        /** @var FixtureArray $fixture */
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $local = TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::PAYMENT);
        $payload = new ApplicationPayload('BB', 'text/plain');
        $binding = HttpRequestBinding::digest('GET', 'payment', '/docs/openapi.json', [], $payload);
        $jti = bin2hex(random_bytes(16));
        $audience = 'mesh://' . $fixture['network_id'] . '/payment';
        $statement = HttpResponseStatement::fromPayload(
            $audience,
            $binding,
            $jti,
            $local->credential->networkId,
            $local->credential->serviceId,
            $local->credential->instanceId,
            $local->credential->credentialId,
            200,
            $payload,
        );
        $signature = $local->signer->sign($statement->canonicalJson(), new KeyId($local->credential->publicKeyId->value));
        $final = ContentMetadata::requestHeaders($payload, [
            [MeshHttpHeaders::RESPONSE_DOCUMENT, $statement->canonicalJson()],
            [MeshHttpHeaders::RESPONSE_SIGNATURE, $signature->detachedJws],
        ]);
        $prefix = "HTTP/1.1 100 Continue\r\nX-Benign: hint\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": forged-interim-document\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": forged-interim-proof\r\n\r\n"
            . "HTTP/1.1 200 OK\r\n";
        foreach ($final as $header) {
            $prefix .= $header[0] . ': ' . $header[1] . "\r\n";
        }
        $prefix .= "\r\n";
        $raw = $this->fetch($prefix, 2);
        $verifier = new HttpResponseVerifier(
            TwoNodeHttpFixture::directory($fixture),
            new AbsentRevocation(),
            TwoNodeHttpFixture::issuer($fixture),
        );
        $node = $fixture['nodes'][TwoNodeHttpFixture::PAYMENT];
        $verified = $verifier->verify(
            $raw,
            $payload,
            $audience,
            $binding,
            $jti,
            new NetworkId($fixture['network_id']),
            new InstanceRecord(
                new ServiceId($node['service_id']),
                new InstanceId($node['instance_id']),
                new Revision(1),
                'http://127.0.0.1:1',
                UtcTimestamp::parse('2026-12-31T00:00:00Z'),
            ),
            $clock->now(),
        );

        self::assertSame(200, $verified->status);
        self::assertSame('BB', $raw->body);
        self::assertStringNotContainsString('forged-interim-proof', $this->joined($raw));
    }

    public function testDuplicateFinalProofsArePreservedAndRejected(): void
    {
        $raw = $this->fetch(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": proof-document-a\r\n"
            . MeshHttpHeaders::RESPONSE_DOCUMENT . ": proof-document-b\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": proof-signature-a\r\n"
            . MeshHttpHeaders::RESPONSE_SIGNATURE . ": proof-signature-b\r\n\r\n",
            2,
        );
        self::assertSame(
            ['proof-document-a', 'proof-document-b'],
            $this->values($raw, MeshHttpHeaders::RESPONSE_DOCUMENT),
        );
        self::assertSame(
            ['proof-signature-a', 'proof-signature-b'],
            $this->values($raw, MeshHttpHeaders::RESPONSE_SIGNATURE),
        );
        $message = $this->authenticationFailure($raw, new ApplicationPayload('BB', 'text/plain'));
        self::assertStringNotContainsString('proof-document-a', $message);
        self::assertStringNotContainsString('proof-signature-b', $message);
    }

    public function testMalformedSequencesAndProtocolSwitchingAreRejected(): void
    {
        $folded = $this->failure("HTTP/1.1 100 Continue\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", 2);
        self::assertSame('HTTP transport failed: Header without colon', $folded);

        $broken = $this->failure("HTTP/1.1 200 OK\r\nNotAHeader\r\nContent-Length: 2\r\n\r\n", 2);
        self::assertSame('HTTP transport failed: Header without colon', $broken);

        $named = $this->failure("HTTP/1.1 200 OK\r\nBad_Name: secret-value\r\nContent-Length: 2\r\n\r\n", 2);
        self::assertSame('HTTP response header block is malformed.', $named);
        self::assertStringNotContainsString('secret-value', $named);

        $switching = $this->failure("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 5\r\n\r\n", 5);
        self::assertSame('HTTP protocol switching is not supported.', $switching);

        $incomplete = $this->failure("HTTP/1.1 200 OK\r\nX-Ready: yes", 0);
        self::assertSame('HTTP response header block is malformed.', $incomplete);
    }

    public function testAggregateHeaderLimitSpansInformationalAndFinalBlocks(): void
    {
        $pad = str_repeat('a', 40000);
        $message = $this->failure(
            "HTTP/1.1 100 Continue\r\nX-Pad: " . $pad . "\r\n\r\n"
            . "HTTP/1.1 200 OK\r\nX-Pad: " . $pad . "\r\nContent-Length: 2\r\n\r\n",
            2,
        );

        self::assertSame(
            'HTTP response headers exceeded ' . CurlHttpTransport::MAX_HEADER_BYTES . ' bytes.',
            $message,
        );
        self::assertStringNotContainsString($pad, $message);
    }

    private function fetch(string $prefix, int $bodyBytes): RawHttpResponse
    {
        $root = $this->root();
        $started = $this->start($root, $prefix, $bodyBytes);
        try {
            return (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'http://127.0.0.1:' . $started['port'] . '/doc',
                [],
                '',
                10.0,
                false,
            ));
        } finally {
            $started['process']->stop();
            $this->wipe($root);
        }
    }

    private function failure(string $prefix, int $bodyBytes): string
    {
        $root = $this->root();
        $started = $this->start($root, $prefix, $bodyBytes);
        try {
            (new CurlHttpTransport())->execute(new OutboundHttpRequest(
                'GET',
                'http://127.0.0.1:' . $started['port'] . '/doc',
                [],
                '',
                3.0,
                false,
            ));
            self::fail('malformed response was returned');
        } catch (TransportException $exception) {
            return $exception->getMessage();
        } finally {
            $started['process']->stop();
            $this->wipe($root);
        }
    }

    private function authenticationFailure(RawHttpResponse $raw, ApplicationPayload $payload): string
    {
        $clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        /** @var FixtureArray $fixture */
        $fixture = TwoNodeHttpFixture::enroll($clock);
        $verifier = new HttpResponseVerifier(
            TwoNodeHttpFixture::directory($fixture),
            new AbsentRevocation(),
            TwoNodeHttpFixture::issuer($fixture),
        );
        $node = $fixture['nodes'][TwoNodeHttpFixture::PAYMENT];
        try {
            $verifier->verify(
                $raw,
                $payload,
                'mesh://' . $fixture['network_id'] . '/payment',
                HttpRequestBinding::digest('GET', 'payment', '/docs/openapi.json', [], $payload),
                bin2hex(random_bytes(16)),
                new NetworkId($fixture['network_id']),
                new InstanceRecord(
                    new ServiceId($node['service_id']),
                    new InstanceId($node['instance_id']),
                    new Revision(1),
                    'http://127.0.0.1:1',
                    UtcTimestamp::parse('2026-12-31T00:00:00Z'),
                ),
                $clock->now(),
            );
            self::fail('unauthenticated response was accepted');
        } catch (AuthenticationFailed $exception) {
            return $exception->getMessage();
        }
    }

    /**
     * @return list<string>
     */
    private function names(RawHttpResponse $raw): array
    {
        $names = [];
        foreach ($raw->headers as $header) {
            $names[] = strtolower($header[0]);
        }

        return $names;
    }

    /**
     * @return list<string>
     */
    private function values(RawHttpResponse $raw, string $name): array
    {
        $values = [];
        foreach ($raw->headers as $header) {
            if (strtolower($header[0]) === strtolower($name)) {
                $values[] = $header[1];
            }
        }

        return $values;
    }

    private function joined(RawHttpResponse $raw): string
    {
        $text = '';
        foreach ($raw->headers as $header) {
            $text .= $header[0] . ': ' . $header[1] . "\n";
        }

        return $text;
    }

    /**
     * @return array{process: TwoNodeHttpProcess, port: int}
     */
    private function start(string $root, string $prefix, int $bodyBytes): array
    {
        $port = TwoNodeHttpProcess::allocatePort();
        $prefixPath = $root . '/prefix.http';
        file_put_contents($prefixPath, $prefix);
        $process = TwoNodeHttpProcess::startCommand(
            [PHP_BINARY, __DIR__ . '/limit-server.php'],
            $root . '/server.log',
            [
                'GEMVC_LIMIT_PORT' => (string) $port,
                'GEMVC_PREFIX_FILE' => $prefixPath,
                'GEMVC_BODY_BYTES' => (string) $bodyBytes,
                'GEMVC_RESULT_FILE' => $root . '/result.json',
                'GEMVC_CHUNKED' => '0',
            ],
        );
        $deadline = microtime(true) + 8.0;
        while (microtime(true) < $deadline && !str_contains($process->log(), 'ready')) {
            usleep(20_000);
        }
        if (!str_contains($process->log(), 'ready')) {
            $process->stop();
            $this->wipe($root);
            self::fail('limit server did not start');
        }

        return ['process' => $process, 'port' => $port];
    }

    private function root(): string
    {
        $root = sys_get_temp_dir() . '/mesh-http-headers-' . bin2hex(random_bytes(8));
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
