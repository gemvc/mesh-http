<?php

declare(strict_types=1);

$port = getenv('GEMVC_ECHO_PORT');
if (!is_string($port) || $port === '') {
    fwrite(STDERR, "GEMVC_ECHO_PORT missing\n");
    exit(1);
}
$server = stream_socket_server('tcp://127.0.0.1:' . $port, $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, $errstr . "\n");
    exit(1);
}
echo "ready\n";
$client = @stream_socket_accept($server, 20);
if ($client === false) {
    exit(0);
}
$raw = '';
while ($raw === '' || !str_contains($raw, "\r\n\r\n")) {
    $chunk = fread($client, 8192);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $raw .= $chunk;
    if (strlen($raw) > 1048576) {
        break;
    }
}
$headerEnd = strpos($raw, "\r\n\r\n");
$headers = $headerEnd === false ? $raw : substr($raw, 0, $headerEnd);
$body = $headerEnd === false ? '' : substr($raw, $headerEnd + 4);
$length = 0;
$type = 'application/octet-stream';
foreach (explode("\r\n", $headers) as $line) {
    if (stripos($line, 'Content-Length:') === 0) {
        $length = (int) trim(substr($line, 15));
    }
    if (stripos($line, 'Content-Type:') === 0) {
        $type = trim(substr($line, 13));
    }
}
while (strlen($body) < $length) {
    $need = $length - strlen($body);
    if ($need < 1) {
        break;
    }
    $chunk = fread($client, $need);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $body .= $chunk;
}
$response = "HTTP/1.1 200 OK\r\nContent-Type: " . $type . "\r\nContent-Length: " . strlen($body) . "\r\nConnection: close\r\n\r\n" . $body;
fwrite($client, $response);
fclose($client);
