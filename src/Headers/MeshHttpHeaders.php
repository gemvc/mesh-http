<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Headers;

final class MeshHttpHeaders
{
    public const WORKLOAD_TOKEN = 'X-Gemvc-Workload-Token';

    public const RESPONSE_DOCUMENT = 'X-Gemvc-Response-Document';

    public const RESPONSE_SIGNATURE = 'X-Gemvc-Response-Signature';

    public const SCHEMA_REF = 'X-Gemvc-Schema-Ref';

    public const DELEGATOR_GRANT = 'X-Gemvc-Delegator-Grant';

    public const DELEGATOR_GRANT_SIGNATURE = 'X-Gemvc-Delegator-Grant-Signature';

    public const USER_DELEGATION = 'X-Gemvc-User-Delegation';

    public const MAX_WORKLOAD_TOKEN_BYTES = 8192;

    public const MAX_GRANT_ENCODING_BYTES = 16384;

    public const MAX_GRANT_SIGNATURE_BYTES = 4096;

    public const MAX_USER_DELEGATION_BYTES = 8192;
}
