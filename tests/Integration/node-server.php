<?php

declare(strict_types=1);

require dirname(__DIR__, 2) . '/vendor/autoload.php';

\Gemvc\Mesh\Http\Tests\Integration\TwoNodeHttpProcess::serve();
