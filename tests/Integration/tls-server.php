<?php

declare(strict_types=1);

$cert = getenv('GEMVC_TLS_CERT');
$key = getenv('GEMVC_TLS_KEY');
$port = getenv('GEMVC_TLS_PORT');
$mode = getenv('GEMVC_TLS_MODE') ?: 'ok';
if (!is_string($cert) || !is_string($key) || !is_string($port) || $cert === '' || $key === '' || $port === '') {
    fwrite(STDERR, "TLS fixture environment is incomplete.\n");
    exit(1);
}
$context = stream_context_create([
    'ssl' => [
        'local_cert' => $cert,
        'local_pk' => $key,
        'allow_self_signed' => false,
        'verify_peer' => false,
        'verify_peer_name' => false,
    ],
]);
$server = stream_socket_server(
    'tls://127.0.0.1:' . $port,
    $errno,
    $errstr,
    STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
    $context,
);
if ($server === false) {
    fwrite(STDERR, $errstr . "\n");
    exit(1);
}
echo "ready\n";
while ($client = @stream_socket_accept($server, 20)) {
    $raw = '';
    while ($raw === '' || !str_contains($raw, "\r\n\r\n")) {
        $chunk = fread($client, 8192);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $raw .= $chunk;
        if (strlen($raw) > 65536) {
            break;
        }
    }
    if ($mode === 'redirect') {
        $response = "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:9/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    } else {
        $response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    }
    fwrite($client, $response);
    fclose($client);
}
