<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Routing;

use Gemvc\Mesh\Contracts\Discovery\ResolvedTarget;
use Gemvc\Mesh\Contracts\Discovery\ResolveQuery;
use Gemvc\Mesh\Contracts\Discovery\ServiceResolver;
use Gemvc\Mesh\Contracts\Routing\LogicalRoute;

/**
 * HTTP-method-aware resolution. Implementations may wrap the published
 * ServiceResolver contract; mesh-http does not depend on a Registry package.
 */
interface LogicalRouteResolver extends ServiceResolver
{
    public function resolveRoute(ResolveQuery $query, LogicalRoute $route): ResolvedTarget;
}
