<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Invoke;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;

/**
 * Expected-destination membership check using mesh-identity assessor and local observations.
 *
 * This is not authentication of the TCP/TLS peer. A cached ServiceView does not authorize send.
 */
final class DestinationTrust
{
    public function __construct(
        private readonly MembershipDirectory $memberships,
        private readonly NetworkRevocationSource $revocations,
        private readonly TrustAnchor $issuer,
        private readonly DestinationMembershipLookup $destinations,
        private readonly MembershipAssessor $assessor = new MembershipAssessor(),
    ) {
    }

    public function assertSendable(NetworkId $network, InstanceRecord $instance, UtcTimestamp $now): void
    {
        $credentialId = $this->destinations->credentialIdFor($network, $instance->serviceId, $instance->instanceId);
        if ($credentialId === null) {
            throw new AuthenticationFailed('Destination membership is not available.');
        }
        $stored = $this->memberships->find($network, $credentialId);
        if ($stored === null) {
            throw new AuthenticationFailed('Destination membership is not available.');
        }
        $credential = $stored->credential;
        if (
            $credential->networkId->value !== $network->value
            || $credential->serviceId->value !== $instance->serviceId->value
            || $credential->instanceId->value !== $instance->instanceId->value
        ) {
            throw new AuthenticationFailed('Selected instance does not match the authorized destination identity.');
        }
        if (!$credential->authorizes(NodeCapability::SynchronousCommunication)) {
            throw new AuthorizationDenied('Destination is not authorized for synchronous_communication.');
        }
        $scoped = $this->revocations->observe($credential, $now);
        if ($scoped->networkId->value !== $network->value) {
            throw new AuthenticationFailed('Revocation information is not scoped to this network.');
        }
        $assessment = $this->assessor->assess(
            $stored->document,
            $this->issuer,
            $network,
            $now,
            $scoped->observation,
        );
        if ($assessment->state !== MembershipState::Active) {
            throw new AuthenticationFailed('Destination membership is not active.');
        }
    }
}
