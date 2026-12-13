<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Unit;

use Gemvc\Mesh\Contracts\Delegation\DelegationBinding;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\TransportException;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Delegation\UserDelegationCall;
use Gemvc\Mesh\Http\Headers\MeshHttpHeaders;
use Gemvc\Mesh\Http\Headers\MeshSecurityHeaders;
use Gemvc\Mesh\Http\Inbound\InboundTransportContext;
use Gemvc\Mesh\Http\Inbound\ReceivedHttpRequest;
use Gemvc\Mesh\Http\Tests\Support\DelegatedHttpNodes;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Delegation\CanonicalGrantRevocationSet;
use PHPUnit\Framework\TestCase;

final class DelegationHttpTest extends TestCase
{
    private static RsaKeyPair $authority;

    private static RsaKeyPair $ledgerKeys;

    private static RsaKeyPair $paymentKeys;

    public static function setUpBeforeClass(): void
    {
        self::$authority = RsaKeyPair::generate();
        self::$ledgerKeys = RsaKeyPair::generate();
        self::$paymentKeys = RsaKeyPair::generate();
    }

    public function testWorkloadOnlyRoundTripAndProfileWDigestAreUnchanged(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys, true, false);
        $payload = new ApplicationPayload("\x00\x01", 'application/octet-stream');
        $response = $nodes->invoker->invoke($this->request($nodes, 'pay', $payload));
        $fields = HttpRequestBinding::fields('POST', 'payment', '/pay', ['order' => '1'], $payload);
        $digest = HttpRequestBinding::digest('POST', 'payment', '/pay', ['order' => '1'], $payload);

        self::assertSame(422, $response->status);
        self::assertSame("\x00\xFF\xFE", $response->payload->bytes);
        self::assertSame(1, $nodes->transport->businessExecutions);
        self::assertSame($digest, DelegationBinding::profileW($fields));
        self::assertStringStartsWith('v2|http|', $digest);
        self::assertSame(10, count($fields));
        self::assertNotNull($nodes->recording->last);
        self::assertFalse(MeshSecurityHeaders::hasAnyDelegationHeader($nodes->recording->last->headers));
    }

    public function testDelegatedInvocationAndUserEndpointSucceed(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $response = $nodes->invoker->invokeDelegated(
            $this->request($nodes, 'userPay'),
            $this->userCall($nodes),
        );
        $headers = $this->captured($nodes)->headers;
        $grant = MeshSecurityHeaders::decodeGrant($headers);
        $statement = MeshSecurityHeaders::statement($headers);
        $fields = HttpRequestBinding::fields(
            'POST',
            'payment',
            '/user-pay',
            ['order' => '1'],
            new ApplicationPayload("\x00\x01", 'application/octet-stream'),
        );
        $profileW = DelegationBinding::profileW($fields);
        $parts = explode('.', $statement);
        $statementJson = \Gemvc\Mesh\Identity\Crypto\Base64Url::decode($parts[1]);
        $profileD = DelegationBinding::profileD($fields, $grant->payloadJson, $statementJson);

        self::assertSame(422, $response->status);
        self::assertSame("\x00\xFF\xFE", $response->payload->bytes);
        self::assertTrue($response->isDownstreamError());
        self::assertSame(1, $nodes->transport->businessExecutions);
        self::assertStringStartsWith('v2|http|', $profileW);
        self::assertStringStartsWith('v2|http-delegation|', $profileD);
        self::assertNotSame($profileW, $profileD);
        self::assertStringNotContainsString('Bearer', $statementJson);
    }

    public function testUserAndWorkloadEndpointAcceptsDelegation(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $response = $nodes->invoker->invokeDelegated($this->request($nodes, 'bothPay'), $this->userCall($nodes));
        self::assertSame(422, $response->status);
        self::assertSame(1, $nodes->transport->businessExecutions);
    }

    public function testWorkloadOnlyCannotAccessUserEndpoint(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $this->expectException(AuthorizationDenied::class);
        $nodes->invoker->invoke($this->request($nodes, 'userPay'));
    }

    public function testInvokeWithUserSubjectDoesNotDowngradeToWorkloadOnly(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $this->expectException(AuthorizationDenied::class);
        $nodes->invoker->invoke(new InvocationRequest(
            new LogicalRoute($nodes->paymentId, 'Invoice', 'pay', HttpMethod::Post),
            new HeaderMap([]),
            ['order' => '1'],
            new ApplicationPayload("\x00\x01", 'application/octet-stream'),
            5.0,
            new VerifiedUserContext('42', 'https://auth.example', ['clerk'], 'ledger'),
            null,
        ));
    }

    public function testMissingGrantIsRejectedWithoutBusinessExecution(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $captured = $this->captured($nodes);
        $headers = $this->withoutHeader($captured->headers, MeshHttpHeaders::DELEGATOR_GRANT);
        try {
            $nodes->inbound->authenticate($this->received($headers, $captured->body));
            self::fail('Missing grant was accepted.');
        } catch (AuthenticationFailed) {
        }
        self::assertSame(1, $nodes->transport->businessExecutions);
    }

    public function testMissingStatementIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $headers = $this->withoutHeader($this->captured($nodes)->headers, MeshHttpHeaders::USER_DELEGATION);
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($headers, $this->captured($nodes)->body));
    }

    public function testDuplicateSecurityHeadersAreRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $headers = $this->captured($nodes)->headers;
        $headers[] = [MeshHttpHeaders::USER_DELEGATION, 'duplicate'];
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($headers, $this->captured($nodes)->body));
    }

    public function testUnsignedUserHeadersAreRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $headers = $this->captured($nodes)->headers;
        $headers[] = ['X-User-Id', '42'];
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($headers, $this->captured($nodes)->body));
    }

    public function testProfileDCannotDowngradeToProfileW(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $headers = [];
        foreach ($this->captured($nodes)->headers as $entry) {
            $name = strtolower($entry[0]);
            if (
                $name === strtolower(MeshHttpHeaders::DELEGATOR_GRANT)
                || $name === strtolower(MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE)
                || $name === strtolower(MeshHttpHeaders::USER_DELEGATION)
            ) {
                continue;
            }
            $headers[] = $entry;
        }
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($headers, $this->captured($nodes)->body, '/user-pay'));
    }

    public function testInvalidGrantSignatureIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $headers = $this->replaceHeader(
            $this->captured($nodes)->headers,
            MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE,
            'e30..e30',
        );
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($headers, $this->captured($nodes)->body));
    }

    public function testBodyModificationIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($this->captured($nodes)->headers, "\x00\x02"));
    }

    public function testForgedProxyHttpsMetadataIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $headers = $this->captured($nodes)->headers;
        $headers[] = ['X-Forwarded-Proto', 'https'];
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($headers, $this->captured($nodes)->body));
    }

    public function testPlainHttpDelegationIsRejectedByDefault(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys, false);
        $this->expectException(TransportException::class);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
    }

    public function testTrustedProxyTlsTerminationAllowsDelegation(): void
    {
        $nodes = DelegatedHttpNodes::start(
            self::$authority,
            self::$ledgerKeys,
            self::$paymentKeys,
            true,
            true,
            null,
            false,
            new InboundTransportContext(false, true, true),
        );
        $response = $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        self::assertSame(422, $response->status);
        self::assertSame(1, $nodes->transport->businessExecutions);
        self::assertNotNull($nodes->recording->last);
    }

    public function testInsufficientDelegatedPermissionsAreRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $this->expectException(AuthorizationDenied::class);
        $nodes->invoker->invokeDelegated(
            $this->request($nodes, 'userPay'),
            new UserDelegationCall(
                new VerifiedUserContext('42', 'https://auth.example', ['guest'], 'ledger'),
                $nodes->clock->now()->instant->getTimestamp() + 600,
                ['invoice.pay'],
                'acme',
            ),
        );
    }

    public function testCrossNetworkInvocationIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $inbound = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys)->inbound;
        $this->expectException(AuthenticationFailed::class);
        $inbound->authenticate($this->received($this->captured($nodes)->headers, $this->captured($nodes)->body));
    }

    public function testRevokedWorkloadIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->membershipRevocations->kind = RevocationObservationKind::Effective;
        $this->expectException(AuthenticationFailed::class);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
    }

    public function testRevokedGrantIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->grantRevocations->load($nodes->grantAuthority->signRevocationSet(new CanonicalGrantRevocationSet(
            $nodes->network,
            UtcTimestamp::parse('2026-12-13T22:00:30Z'),
            UtcTimestamp::parse('2026-12-13T22:02:00Z'),
            [new DelegatorGrantRevoke('dgr-http', $nodes->grant->grantId, $nodes->grant->subjectCredentialId, $nodes->clock->now())],
        )));
        $this->expectException(AuthenticationFailed::class);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
    }

    public function testRepeatedDelegationWithFreshWorkloadProofIsRejected(): void
    {
        $nodes = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $first = $nodes->recording->last;
        self::assertNotNull($first);
        $nodes->invoker->invokeDelegated($this->request($nodes, 'userPay'), $this->userCall($nodes));
        $second = $nodes->recording->last;
        self::assertNotNull($second);
        $reused = [];
        $statement = MeshSecurityHeaders::statement($first->headers);
        foreach ($second->headers as $entry) {
            if (strtolower($entry[0]) === strtolower(MeshHttpHeaders::USER_DELEGATION)) {
                $reused[] = [MeshHttpHeaders::USER_DELEGATION, $statement];
            } else {
                $reused[] = $entry;
            }
        }
        $this->expectException(AuthenticationFailed::class);
        $nodes->inbound->authenticate($this->received($reused, $second->body));
    }

    public function testMeasuredDelegatedVersusWorkloadOnlyLatency(): void
    {
        $workload = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys, true, false);
        $delegated = DelegatedHttpNodes::start(self::$authority, self::$ledgerKeys, self::$paymentKeys);
        $rounds = 8;
        $w = [];
        $d = [];
        for ($i = 0; $i < $rounds; $i++) {
            $start = hrtime(true);
            $workload->invoker->invoke($this->request($workload, 'pay'));
            $w[] = hrtime(true) - $start;
            $start = hrtime(true);
            $delegated->invoker->invokeDelegated($this->request($delegated, 'userPay'), $this->userCall($delegated));
            $d[] = hrtime(true) - $start;
        }
        $headers = $this->captured($delegated)->headers;
        $grant = 0;
        $statement = 0;
        $token = 0;
        foreach ($headers as $entry) {
            $name = strtolower($entry[0]);
            if ($name === strtolower(MeshHttpHeaders::WORKLOAD_TOKEN)) {
                $token = strlen($entry[1]);
            }
            if ($name === strtolower(MeshHttpHeaders::DELEGATOR_GRANT) || $name === strtolower(MeshHttpHeaders::DELEGATOR_GRANT_SIGNATURE)) {
                $grant += strlen($entry[1]);
            }
            if ($name === strtolower(MeshHttpHeaders::USER_DELEGATION)) {
                $statement = strlen($entry[1]);
            }
        }
        fwrite(
            STDERR,
            sprintf(
                "\nmeasured_ms workload_only=%.3f delegated=%.3f header_bytes token=%d grant=%d statement=%d extra=%d rounds=%d (hrtime, not estimates)\n",
                array_sum($w) / $rounds / 1e6,
                array_sum($d) / $rounds / 1e6,
                $token,
                $grant,
                $statement,
                $grant + $statement,
                $rounds,
            ),
        );
        self::assertGreaterThan(0, $grant + $statement);
    }

    private function captured(DelegatedHttpNodes $nodes): OutboundHttpRequest
    {
        $last = $nodes->recording->last;
        self::assertNotNull($last);

        return $last;
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     */
    private function received(array $headers, string $body, string $path = '/user-pay'): ReceivedHttpRequest
    {
        return new ReceivedHttpRequest('POST', $path, ['order' => '1'], $headers, $body);
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    private function withoutHeader(array $headers, string $name): array
    {
        $needle = strtolower($name);
        $out = [];
        foreach ($headers as $entry) {
            if (strtolower($entry[0]) !== $needle) {
                $out[] = $entry;
            }
        }

        return $out;
    }

    /**
     * @param list<array{0: string, 1: string}> $headers
     * @return list<array{0: string, 1: string}>
     */
    private function replaceHeader(array $headers, string $name, string $value): array
    {
        $needle = strtolower($name);
        $out = [];
        foreach ($headers as $entry) {
            $out[] = strtolower($entry[0]) === $needle ? [$entry[0], $value] : $entry;
        }

        return $out;
    }

    private function request(DelegatedHttpNodes $nodes, string $method, ?ApplicationPayload $payload = null): InvocationRequest
    {
        $pathMethod = $method;
        return new InvocationRequest(
            new LogicalRoute($nodes->paymentId, 'Invoice', $pathMethod, HttpMethod::Post),
            new HeaderMap([]),
            ['order' => '1'],
            $payload ?? new ApplicationPayload("\x00\x01", 'application/octet-stream'),
            5.0,
            null,
            null,
        );
    }

    private function userCall(DelegatedHttpNodes $nodes): UserDelegationCall
    {
        return new UserDelegationCall(
            new VerifiedUserContext('42', 'https://auth.example', ['clerk'], 'ledger'),
            $nodes->clock->now()->instant->getTimestamp() + 600,
            ['invoice.pay'],
            'acme',
        );
    }
}
