<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Clock\InstantClock;

final class FixedClock implements InstantClock
{
    public function __construct(private UtcTimestamp $instant)
    {
    }

    public function now(): UtcTimestamp
    {
        return $this->instant;
    }

    public function set(UtcTimestamp $instant): void
    {
        $this->instant = $instant;
    }
}
