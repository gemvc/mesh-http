<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Http\Identity;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;

final readonly class LocalWorkload
{
    public function __construct(
        public MembershipCredential $credential,
        public RsaPrivateKey $memberKey,
        public Rs256Signer $signer,
        public string $contractVersion,
        public string $audiencePrefix,
    ) {
    }

    public function audienceFor(string $destinationService): string
    {
        return $this->audiencePrefix . '/' . $destinationService;
    }
}
