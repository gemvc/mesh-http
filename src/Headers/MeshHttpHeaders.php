<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Headers;

final class MeshHttpHeaders
{
    public const WORKLOAD_TOKEN = 'X-Gemvc-Workload-Token';

    public const RESPONSE_DOCUMENT = 'X-Gemvc-Response-Document';

    public const RESPONSE_SIGNATURE = 'X-Gemvc-Response-Signature';

    public const SCHEMA_REF = 'X-Gemvc-Schema-Ref';
}
