<?php

declare(strict_types=1);

$port = getenv('GEMVC_LIMIT_PORT');
$prefixPath = getenv('GEMVC_PREFIX_FILE');
$bodyBytes = getenv('GEMVC_BODY_BYTES');
$resultPath = getenv('GEMVC_RESULT_FILE');
$chunked = getenv('GEMVC_CHUNKED') === '1';
if (
    !is_string($port) || $port === ''
    || !is_string($prefixPath) || $prefixPath === ''
    || !is_string($bodyBytes) || preg_match('/\A[0-9]+\z/', $bodyBytes) !== 1
    || !is_string($resultPath) || $resultPath === ''
) {
    fwrite(STDERR, "limit server environment is incomplete\n");
    exit(1);
}
$prefix = file_get_contents($prefixPath);
if (!is_string($prefix)) {
    fwrite(STDERR, "prefix file is unreadable\n");
    exit(1);
}
$total = (int) $bodyBytes;
$server = stream_socket_server('tcp://127.0.0.1:' . $port, $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, $errstr . "\n");
    exit(1);
}
echo "ready\n";
$client = stream_socket_accept($server, 20);
if ($client === false) {
    file_put_contents($resultPath, '{"completed":false,"bytes_written":0}' . "\n");
    exit(0);
}
$imported = socket_import_stream($client);
if ($imported !== false) {
    socket_set_option($imported, SOL_SOCKET, SO_SNDBUF, 8192);
}
stream_set_timeout($client, 15);
stream_set_write_buffer($client, 0);
$raw = '';
while (!str_contains($raw, "\r\n\r\n")) {
    $chunk = fread($client, 8192);
    if ($chunk === false || $chunk === '') {
        break;
    }
    $raw .= $chunk;
    if (strlen($raw) > 65536) {
        break;
    }
}
$bytesWritten = 0;
$completed = false;
$write = static function ($socket, string $bytes) use (&$bytesWritten): bool {
    if (!is_resource($socket)) {
        return false;
    }
    $offset = 0;
    $length = strlen($bytes);
    while ($offset < $length) {
        $written = fwrite($socket, substr($bytes, $offset, 4096));
        if ($written === false || $written === 0) {
            return false;
        }
        $offset += $written;
        $bytesWritten += $written;
    }

    return true;
};
$ok = $write($client, $prefix);
if ($ok && $chunked) {
    $sent = 0;
    while ($sent < $total) {
        $piece = min(4096, $total - $sent);
        $payload = str_repeat('B', $piece);
        $frame = dechex($piece) . "\r\n" . $payload . "\r\n";
        if (!$write($client, $frame)) {
            $ok = false;
            break;
        }
        $sent += $piece;
    }
    if ($ok) {
        $ok = $write($client, "0\r\n\r\n");
    }
} elseif ($ok) {
    $sent = 0;
    while ($sent < $total) {
        $piece = min(4096, $total - $sent);
        if (!$write($client, str_repeat('B', $piece))) {
            $ok = false;
            break;
        }
        $sent += $piece;
    }
}
$completed = $ok;
file_put_contents($resultPath, json_encode(['completed' => $completed, 'bytes_written' => $bytesWritten], JSON_THROW_ON_ERROR));
fclose($client);
