<?php

declare(strict_types=1);

ini_set('default_charset', '');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url(is_string($uri) ? $uri : '/', PHP_URL_PATH);
if (!is_string($path) || $path === '') {
    $path = '/';
}
$body = file_get_contents('php://input');
if (!is_string($body)) {
    $body = '';
}

if ($method === 'GET' && $path === '/ready') {
    header('Content-Type: text/plain; charset=us-ascii');
    echo 'ok';
    return;
}

if ($path === '/echo') {
    $type = $_SERVER['CONTENT_TYPE'] ?? 'application/octet-stream';
    if (!is_string($type) || $type === '') {
        $type = 'application/octet-stream';
    }
    header('Content-Type: ' . $type, true);
    header('Content-Length: ' . (string) strlen($body));
    echo $body;
    return;
}

if ($path === '/redirect') {
    header('Location: http://127.0.0.1:9/stolen', true, 302);
    echo 'redirect';
    return;
}

if ($path === '/slow') {
    sleep(3);
    header('Content-Type: text/plain; charset=us-ascii');
    echo 'slow';
    return;
}

if ($path === '/huge') {
    $bytes = str_repeat('A', 5242881);
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . (string) strlen($bytes));
    echo $bytes;
    return;
}

if ($path === '/headers') {
    $captured = [];
    foreach ($_SERVER as $key => $value) {
        if (is_string($key) && is_string($value) && (str_starts_with($key, 'HTTP_') || $key === 'CONTENT_TYPE')) {
            $captured[$key] = $value;
        }
    }
    $json = json_encode($captured, JSON_THROW_ON_ERROR);
    header('Content-Type: application/json');
    echo $json;
    return;
}

http_response_code(404);
echo 'no';
