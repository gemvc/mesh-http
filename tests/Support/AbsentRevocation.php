<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Tests\Support;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Enrollment\ScopedRevocation;

final class AbsentRevocation implements NetworkRevocationSource
{
    public function observe(MembershipCredential $credential, UtcTimestamp $now): ScopedRevocation
    {
        $freshUntil = UtcTimestamp::parse(
            $now->instant->setTimestamp($now->instant->getTimestamp() + 60)->format('Y-m-d\TH:i:s\Z')
        );

        return new ScopedRevocation(
            $credential->networkId,
            new RevocationObservation(RevocationObservationKind::Absent, $now, $freshUntil, null),
        );
    }
}
