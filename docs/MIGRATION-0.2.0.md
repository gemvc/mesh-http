# Migrating mesh-http 0.1.0 → 0.2.0

This is a breaking constructor change. It is not a patch on `0.1.0`.

`0.2.0` is a Technical Preview. Production source for the behavioral change is `0f1261a9ab489b287daa1c04600d153f85bf7f88`. Release documentation may sit on a later commit that does not change `src/`.

## What changed

- `HttpSynchronousInvoker` depends on `Gemvc\Mesh\Contracts\Discovery\ServiceResolver`, not `StaticServiceResolver`.
- Local HTTP policy is `Gemvc\Mesh\Http\Destination\DestinationPolicyLookup`. Discovery metadata must not set TLS verification or destination restrictions.
- `Gemvc\Mesh\Http\Invoke\DestinationTrust` is required. Expected destination membership is assessed before `HttpRoundTrip::execute`.
- `HttpResponseVerifier` is unchanged and still runs after the response is received.

## 0.1.0 constructor

```php
$invoker = new HttpSynchronousInvoker(
    new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), $network),
    $transport,
    $local,
    $clock,
    new WorkloadPermissionEvaluator(),
    new HttpResponseVerifier($directory, $revocations, $issuer),
    [NodeCapability::Business, NodeCapability::SynchronousCommunication],
    [NodeCapability::Business, NodeCapability::SynchronousCommunication],
    $network,
);
```

## 0.2.0 constructor

```php
$index = new DestinationMembershipIndex();
$index->remember($peerMembership->credential);

$invoker = new HttpSynchronousInvoker(
    new StaticServiceResolver($catalog, new FirstReadyInstanceSelector(), $network),
    $transport,
    $local,
    $clock,
    new WorkloadPermissionEvaluator(),
    new HttpResponseVerifier($directory, $revocations, $issuer),
    [NodeCapability::Business, NodeCapability::SynchronousCommunication],
    [NodeCapability::Business, NodeCapability::SynchronousCommunication],
    $network,
    new DestinationTrust($directory, $revocations, $issuer, $index),
    $catalog,
);
```

`$catalog` is optional when the resolver is `StaticServiceResolver`: the invoker then calls `$resolver->catalog()`. Passing the catalog is explicit and preferred.

## DestinationTrust

```php
new DestinationTrust(
    $directory,   // MembershipDirectory already used for inbound/response checks
    $revocations, // NetworkRevocationSource
    $issuer,      // configured TrustAnchor
    $lookup,      // DestinationMembershipLookup
);
```

`DestinationTrust` uses `MembershipAssessor`. It does not implement a second trust policy. It is not TCP or TLS peer authentication.

## DestinationMembershipLookup and DestinationMembershipIndex

`MembershipDirectory` looks up by credential id. The invoker selects an instance id. `DestinationMembershipLookup` maps network + service + instance to a credential id the directory already holds.

```php
$index = new DestinationMembershipIndex();
foreach ($trustedCredentials as $credential) {
    $index->remember($credential);
}
```

Populate the index from the same verified memberships used for inbound authentication. Do not fill it from unsigned Registry JSON. If the lookup returns null, send fails closed (`AuthenticationFailed`: destination membership is not available).

## DestinationPolicyLookup

```php
interface DestinationPolicyLookup
{
    public function policyFor(ServiceId $serviceId, InstanceId $instanceId): TransportPolicy;
}
```

`StaticServiceCatalog` implements it via `policyFor()` / `peerByInstance()`. `TransportPolicy` remains local: `allowPlainHttp`, `tlsCaFile`, `allowedPeerAddresses`. A `ServiceView` must not be used as a policy source.

Missing policy: `TransportException` (`Destination transport policy is not configured.` or catalog `NoSuitableInstanceException`). Unauthorized URL: `DestinationGuard::assertAllowed`.

## StaticServiceResolver

`StaticServiceResolver` implements `LogicalRouteResolver` (which extends `ServiceResolver`). Existing catalogs, `add(StaticPeer)`, and `resolveRoute()` remain. Static routing is still supported.

## Custom ServiceResolver

A Registry-backed resolver may implement only `ServiceResolver::resolve()`. The invoker then requires `DestinationPolicyLookup` (no `catalog()` fallback) and checks that the resolved HTTP method matches `LogicalRoute::$httpMethod`. Prefer `LogicalRouteResolver::resolveRoute()` when the caller has an HTTP method.

mesh-http does not depend on mesh-registry.

## Local membership and revocation

Before each send, `DestinationTrust` requires:

- a credential id for the selected instance
- that membership in `MembershipDirectory` for the expected network
- matching network, service id, and instance id
- authorized `synchronous_communication`
- `MembershipAssessor` state `Active` using the configured issuer and a network-scoped revocation observation

Provision memberships and revocation observations locally. There is no remote identity or Registry lookup on the ordinary invoke path.

## Fail-closed (before HTTP execution)

Transport is not called when:

- destination membership is missing
- membership is expired
- membership is revoked
- revocation observation is stale or unavailable
- selected instance does not match the authorized identity
- local destination policy is missing or does not authorize the URL

A still-valid discovery cache does not authorize send. `HttpResponseVerifier` still authenticates the responder after receive and does not protect request bytes already transmitted.
