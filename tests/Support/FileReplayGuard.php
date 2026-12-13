<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/** Test-only persistence for PHP's per-request built-in server. */
final class FileReplayGuard implements ReplayGuard
{
    public function __construct(private readonly string $path)
    {
    }

    public function accept(string $nonce, UtcTimestamp $seenAt): void
    {
        if ($nonce === '' || strlen($nonce) > 512) {
            throw new ReplayRejectedException('Replay nonce is invalid.');
        }
        $handle = fopen($this->path, 'c+');
        if ($handle === false) {
            throw new ReplayRejectedException('Replay store could not be opened.');
        }
        try {
            if (!flock($handle, LOCK_EX)) {
                throw new ReplayRejectedException('Replay store could not be locked.');
            }
            rewind($handle);
            $raw = stream_get_contents($handle);
            $decoded = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
            if (!is_array($decoded)) {
                $decoded = [];
            }
            if (isset($decoded[$nonce])) {
                throw new ReplayRejectedException('Replay nonce was already accepted.');
            }
            $decoded[$nonce] = $seenAt->instant->getTimestamp();
            rewind($handle);
            ftruncate($handle, 0);
            fwrite($handle, json_encode($decoded, JSON_THROW_ON_ERROR));
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
