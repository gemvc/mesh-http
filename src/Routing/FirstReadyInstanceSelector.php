<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Routing;

use Gemvc\Mesh\Contracts\Exception\NoSuitableInstanceException;
use Gemvc\Mesh\Contracts\Health\InstanceSelector;
use Gemvc\Mesh\Contracts\Health\SelectionPolicy;
use Gemvc\Mesh\Contracts\Registry\InstanceRecord;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

final class FirstReadyInstanceSelector implements InstanceSelector
{
    /**
     * @param list<InstanceRecord> $candidates
     * @param list<\Gemvc\Mesh\Contracts\Health\HealthObservation> $observations
     */
    public function select(
        array $candidates,
        array $observations,
        SelectionPolicy $policy,
        UtcTimestamp $now,
    ): InstanceRecord {
        $usable = [];
        foreach ($candidates as $candidate) {
            if (!$candidate->isExpired($now)) {
                $usable[] = $candidate;
            }
        }
        if ($usable === []) {
            throw new NoSuitableInstanceException('No unexpired HTTP instance is available.');
        }
        if ($policy === SelectionPolicy::LowestDefinitionRevision) {
            usort(
                $usable,
                static fn (InstanceRecord $left, InstanceRecord $right): int => $left->definitionRevision->value <=> $right->definitionRevision->value
            );
        }

        return $usable[0];
    }
}
