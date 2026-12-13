<?php

declare(strict_types=1);

use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\Revision;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Manifest\HttpMethod;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Payload\ApplicationPayload;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Contracts\Transport\HeaderMap;
use Gemvc\Mesh\Contracts\Transport\InvocationRequest;
use Gemvc\Mesh\Http\Authorization\WorkloadPermissionEvaluator;
use Gemvc\Mesh\Http\Binding\HttpRequestBinding;
use Gemvc\Mesh\Http\Destination\TransportPolicy;
use Gemvc\Mesh\Http\Invoke\HttpResponseVerifier;
use Gemvc\Mesh\Http\Invoke\HttpSynchronousInvoker;
use Gemvc\Mesh\Http\Routing\FirstReadyInstanceSelector;
use Gemvc\Mesh\Http\Routing\StaticPeer;
use Gemvc\Mesh\Http\Routing\StaticServiceCatalog;
use Gemvc\Mesh\Http\Routing\StaticServiceResolver;
use Gemvc\Mesh\Http\Statement\HttpResponseStatement;
use Gemvc\Mesh\Http\Tests\Integration\TwoNodeHttpFixture;
use Gemvc\Mesh\Http\Tests\Integration\TwoNodeHttpProcess;
use Gemvc\Mesh\Http\Tests\Support\AbsentRevocation;
use Gemvc\Mesh\Http\Transport\CurlHttpTransport;
use Gemvc\Mesh\Http\Transport\OutboundHttpRequest;
use Gemvc\Mesh\Identity\Clock\SystemClock;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$root = sys_get_temp_dir() . '/mesh-http-bench-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
$sizes = [
    'empty' => 0,
    '1KiB' => 1024,
    '10KiB' => 10240,
    '100KiB' => 102400,
    '1MiB' => 1048576,
];
$samples = [
    'empty' => 20,
    '1KiB' => 20,
    '10KiB' => 20,
    '100KiB' => 10,
    '1MiB' => 5,
];

$fixture = TwoNodeHttpFixture::enroll();
$fixturePath = $root . '/fixture.json';
TwoNodeHttpFixture::write($fixturePath, $fixture);

$plainPort = TwoNodeHttpProcess::allocatePort();
$meshPort = TwoNodeHttpProcess::allocatePort();
$plain = TwoNodeHttpProcess::startRouter(
    dirname(__DIR__) . '/Integration/raw-http-server.php',
    $plainPort,
    $root . '/plain.log',
);
$mesh = TwoNodeHttpProcess::start(TwoNodeHttpFixture::LEDGER, $fixturePath, $meshPort, $root . '/mesh.log');
TwoNodeHttpProcess::waitUntilReady($plainPort);
TwoNodeHttpProcess::waitUntilReady($meshPort);

$clock = new SystemClock();
$issuer = TwoNodeHttpFixture::issuer($fixture);
$directory = TwoNodeHttpFixture::directory($fixture);
$definition = TwoNodeHttpFixture::definition($fixture, TwoNodeHttpFixture::LEDGER);
$dest = $fixture['nodes'][TwoNodeHttpFixture::LEDGER];
$instance = new InstanceRecord(
    new ServiceId($dest['service_id']),
    new InstanceId($dest['instance_id']),
    new Revision(1),
    'http://127.0.0.1:' . $meshPort,
    UtcTimestamp::parse($clock->now()->instant->setTimestamp($clock->now()->instant->getTimestamp() + 86400)->format('Y-m-d\TH:i:s\Z')),
);
$catalog = new StaticServiceCatalog();
$catalog->add(new StaticPeer(
    $definition,
    $instance,
    new TransportPolicy($instance->serviceId, $instance->instanceId, $instance->baseUrl, true),
));
$network = new NetworkId($fixture['network_id']);
$revocations = new AbsentRevocation();
$invoker = new HttpSynchronousInvoker(
    new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), $network),
    new CurlHttpTransport(),
    TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::PAYMENT),
    $clock,
    new WorkloadPermissionEvaluator(),
    new HttpResponseVerifier($directory, $revocations, $issuer),
    [NodeCapability::Business, NodeCapability::SynchronousCommunication],
    [NodeCapability::Business, NodeCapability::SynchronousCommunication],
    $network,
    TwoNodeHttpFixture::destinationTrust($fixture, $directory, $revocations),
    $catalog,
);
$transport = new CurlHttpTransport();
$local = TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::LEDGER);
$paymentLocal = TwoNodeHttpFixture::localWorkload($fixture, TwoNodeHttpFixture::PAYMENT);
$replays = new InMemoryReplayGuard();

$results = [
    'hardware' => php_uname(),
    'os' => PHP_OS_FAMILY,
    'php' => PHP_VERSION,
    'openssl' => OPENSSL_VERSION_TEXT,
    'runtime' => 'php-cli + PHP built-in server + CurlHttpTransport',
    'concurrency' => 1,
    'methodology' => 'Sequential loopback HTTP. A is raw POST /echo without mesh headers. B is HttpSynchronousInvoker to ledger POST /echo with RS256 request and response authentication, returning the same application bytes. Warmup 2 requests per size, then N samples. Latency is wall microseconds of the full round trip. CPU is ru_utime+ru_stime delta. Memory is PHP memory_get_peak_usage(true) in the client process. HMAC and Ed25519 were not implemented.',
    'sizes' => [],
    'component_overhead_us' => [],
];

try {
    $probe = str_repeat('x', 1024);
    $hashTimes = [];
    $signTimes = [];
    $verifyTimes = [];
    $assessTimes = [];
    $replayTimes = [];
    for ($i = 0; $i < 20; $i++) {
        $t0 = hrtime(true);
        hash('sha256', $probe);
        $hashTimes[] = (hrtime(true) - $t0) / 1000;
        $now = $clock->now();
        $binding = HttpRequestBinding::digest('POST', 'payment', '/pay', [], new ApplicationPayload($probe));
        $t0 = hrtime(true);
        $proof = WorkloadProof::sign($local->memberKey, $local->credential, $local->audienceFor('payment'), new ServiceId('payment'), $now, 60, bin2hex(random_bytes(16)), $binding);
        $signTimes[] = (hrtime(true) - $t0) / 1000;
        $member = RsaPublicKey::fromPem($fixture['nodes'][TwoNodeHttpFixture::LEDGER]['public_pem']);
        $parts = explode('.', $proof->material);
        $t0 = hrtime(true);
        $member->verifySha256($parts[0] . '.' . $parts[1], \Gemvc\Mesh\Identity\Crypto\Base64Url::decode($parts[2]));
        $verifyTimes[] = (hrtime(true) - $t0) / 1000;
        $stored = $directory->find($network, $local->credential->credentialId);
        if ($stored === null) {
            throw new RuntimeException('benchmark membership missing');
        }
        $t0 = hrtime(true);
        (new MembershipAssessor())->assess($stored->document, $issuer, $network, $now, (new AbsentRevocation())->observe($stored->credential, $now)->observation);
        $assessTimes[] = (hrtime(true) - $t0) / 1000;
        $t0 = hrtime(true);
        $replays->accept('bench-' . $i . '-' . bin2hex(random_bytes(8)), $now);
        $replayTimes[] = (hrtime(true) - $t0) / 1000;
        $statement = HttpResponseStatement::fromPayload($local->audienceFor('payment'), $binding, bin2hex(random_bytes(16)), $network, $paymentLocal->credential->serviceId, $paymentLocal->credential->instanceId, $paymentLocal->credential->credentialId, 200, new ApplicationPayload($probe));
        $paymentLocal->signer->sign($statement->canonicalJson(), $paymentLocal->credential->publicKeyId);
    }
    $results['component_overhead_us'] = [
        'payload_sha256_1KiB_median' => median($hashTimes),
        'workload_rs256_sign_median' => median($signTimes),
        'workload_rs256_verify_median' => median($verifyTimes),
        'membership_assess_median' => median($assessTimes),
        'replay_accept_median' => median($replayTimes),
    ];

    foreach ($sizes as $label => $size) {
        $bytes = $size === 0 ? '' : str_repeat('A', $size);
        $payload = new ApplicationPayload($bytes, 'application/octet-stream');
        $n = $samples[$label];
        for ($w = 0; $w < 2; $w++) {
            $transport->execute(new OutboundHttpRequest('POST', 'http://127.0.0.1:' . $plainPort . '/echo', [['Content-Type', $payload->contentType()], ['Content-Length', (string) $payload->size()]], $payload->bytes, 15.0, false));
            $invoker->invoke(new InvocationRequest(new LogicalRoute(new ServiceId('ledger'), 'Ledger', 'echo', HttpMethod::Post), new HeaderMap([]), [], $payload, 15.0, null, null));
        }
        $plainLat = [];
        $meshLat = [];
        $cpuA = [];
        $cpuB = [];
        $memBefore = memory_get_peak_usage(true);
        for ($i = 0; $i < $n; $i++) {
            $ru0 = getrusage();
            $t0 = hrtime(true);
            $transport->execute(new OutboundHttpRequest('POST', 'http://127.0.0.1:' . $plainPort . '/echo', [['Content-Type', $payload->contentType()], ['Content-Length', (string) $payload->size()]], $payload->bytes, 15.0, false));
            $plainLat[] = (hrtime(true) - $t0) / 1000;
            $cpuA[] = cpuDelta($ru0, getrusage());
            $ru1 = getrusage();
            $t1 = hrtime(true);
            $invoker->invoke(new InvocationRequest(new LogicalRoute(new ServiceId('ledger'), 'Ledger', 'echo', HttpMethod::Post), new HeaderMap([]), [], $payload, 15.0, null, null));
            $meshLat[] = (hrtime(true) - $t1) / 1000;
            $cpuB[] = cpuDelta($ru1, getrusage());
        }
        $results['sizes'][$label] = [
            'bytes' => $size,
            'samples' => $n,
            'A_direct_http' => summarize($plainLat, $cpuA),
            'B_mesh_http' => summarize($meshLat, $cpuB),
            'client_peak_memory_bytes' => memory_get_peak_usage(true),
            'client_peak_memory_delta_bytes' => memory_get_peak_usage(true) - $memBefore,
        ];
    }
} finally {
    $plain->stop();
    $mesh->stop();
}

$jsonPath = dirname(__DIR__, 2) . '/docs/validation/benchmark.json';
$mdPath = dirname(__DIR__, 2) . '/docs/BENCHMARK.md';
if (!is_dir(dirname($jsonPath))) {
    mkdir(dirname($jsonPath), 0755, true);
}
file_put_contents($jsonPath, json_encode($results, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
file_put_contents($mdPath, renderMarkdown($results));
fwrite(STDOUT, $mdPath . "\n");

/**
 * @param list<float> $latencies
 * @param list<float> $cpu
 * @return array<string, float>
 */
function summarize(array $latencies, array $cpu): array
{
    sort($latencies);
    $count = count($latencies);
    $sum = array_sum($latencies);
    $rps = $sum > 0 ? $count / ($sum / 1_000_000) : 0.0;

    return [
        'rps' => $rps,
        'median_us' => percentile($latencies, 50),
        'p95_us' => percentile($latencies, 95),
        'p99_us' => percentile($latencies, 99),
        'cpu_median_us' => median($cpu),
    ];
}

/** @param list<float> $values */
function median(array $values): float
{
    return percentile($values, 50);
}

/** @param list<float> $sortedOrUnsorted */
function percentile(array $sortedOrUnsorted, int $p): float
{
    $values = $sortedOrUnsorted;
    sort($values);
    $count = count($values);
    if ($count === 0) {
        return 0.0;
    }
    $index = (int) min($count - 1, max(0, (int) ceil($p / 100 * $count) - 1));

    return $values[$index];
}

/**
 * @param array<string, mixed> $start
 * @param array<string, mixed> $end
 */
function cpuDelta(array $start, array $end): float
{
    $u = ((int) $end['ru_utime.tv_sec'] - (int) $start['ru_utime.tv_sec']) * 1_000_000
        + ((int) $end['ru_utime.tv_usec'] - (int) $start['ru_utime.tv_usec']);
    $s = ((int) $end['ru_stime.tv_sec'] - (int) $start['ru_stime.tv_sec']) * 1_000_000
        + ((int) $end['ru_stime.tv_usec'] - (int) $start['ru_stime.tv_usec']);

    return (float) ($u + $s);
}

/** @param array<string, mixed> $results */
function renderMarkdown(array $results): string
{
    $lines = [
        '# Mesh HTTP benchmark',
        '',
        'Measured, not estimated. HMAC and Ed25519 were not implemented. Fast Internal Trust remains deferred.',
        '',
        '- Hardware/OS: `' . $results['hardware'] . '`',
        '- PHP: `' . $results['php'] . '`',
        '- OpenSSL: `' . $results['openssl'] . '`',
        '- Runtime: ' . $results['runtime'],
        '- Concurrency: ' . $results['concurrency'] . ' (synchronous)',
        '',
        $results['methodology'],
        '',
        '| Size | Samples | A RPS | A median µs | A p95 | A p99 | B RPS | B median µs | B p95 | B p99 |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
    ];
    foreach ($results['sizes'] as $label => $row) {
        $a = $row['A_direct_http'];
        $b = $row['B_mesh_http'];
        $lines[] = sprintf(
            '| %s | %d | %.1f | %.0f | %.0f | %.0f | %.1f | %.0f | %.0f | %.0f |',
            $label,
            $row['samples'],
            $a['rps'],
            $a['median_us'],
            $a['p95_us'],
            $a['p99_us'],
            $b['rps'],
            $b['median_us'],
            $b['p95_us'],
            $b['p99_us'],
        );
    }
    $over = $results['component_overhead_us'];
    $lines[] = '';
    $lines[] = '## Component overhead (median µs, 1 KiB probe, 20 samples, no HTTP)';
    $lines[] = '';
    foreach ($over as $name => $value) {
        $lines[] = '- `' . $name . '`: ' . sprintf('%.0f', $value);
    }
    $lines[] = '';
    $lines[] = 'Raw numbers: `docs/validation/benchmark.json`.';
    $lines[] = '';

    return implode("\n", $lines);
}
