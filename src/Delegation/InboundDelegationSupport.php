<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Delegation;

use Gemvc\Mesh\Identity\Delegation\Rs256DelegatedAuthentication;

/**
 * Optional inbound Profile D configuration. Absence preserves workload-only authentication.
 *
 * `allowPlainHttpDelegation` is disabled by default and lacks confidentiality when enabled.
 */
final readonly class InboundDelegationSupport
{
    public function __construct(
        public Rs256DelegatedAuthentication $authentication,
        public bool $allowPlainHttpDelegation = false,
    ) {
    }
}
