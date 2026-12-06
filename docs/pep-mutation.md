# Constrained ordinary-API mutations

These generic policies are explicit catalog data; they do not add a backend
Grant-context interpreter, DB trigger, identity table or provider-specific path.
Request wire order appends `fieldConstraints`, then `scopeBinding`, after
`contentTypes`. Field constraints order is `allowedFields`, optional
`requiredFields`, optional `domain`. Every added field is digest-bound; omitted
policies preserve existing wire/digests.

`fieldConstraints` admits exact sorted root fields and required subsets on
unsafe bounded JSON or body-none requests. Native JSON values remain opaque;
backend business validation is unchanged. Duplicates, invalid UTF-8, dotted or
modifier keys and unknown fields fail before Grant or backend calls. Actual
field sets are capability-specific, not inferred from names or UI absence.

`scopeBinding` with `recordScope.transport: "pep-mutation"` supports POST body
parent and PATCH/DELETE exact fixed-origin parent lookup. It requires declared
normal-writer invariants: immutable parent within the domain, server-assigned
stable identities, and PEP-only untrusted writers. POST forbids caller identity
and requires an allowed parent. PATCH forbids identity and parent changes. The
lookup has one fixed path template and fixed canonical query, with time/byte
bounds, no redirects, no client-selected projection and no context headers.

First verify the ORIGINAL mutation's full Grant receipt and complete scope.
Only then attach the ordinary backend credential for the single metadata GET.
Verify exact requested identity and actual stored parent against that same
permit. Clamp the write permit to Grant, verified credential and catalog expiry;
check it before/after lookup and immediately before dispatch. Forward the
original body exactly once. No separate public LIST/VIEW grant substitutes for
mutation authorization.

Any scopeBinding opts the complete authenticated provider catalog into unsafe
route coverage: EVERY unsafe capability, across credential modes and enabled
states, needs fieldConstraints and a nonempty domain. Protected-domain unsafe
routes need matching scopeBinding and agreeing invariant profile. Classification
comes only from signed catalog fields; there is no second registry or path/alias
inference. Trusted catalog authors still own the accuracy/completeness of that
route classification.

A separately configured [root response projection](native-query-read.md)
whitelists successful POST/PATCH output fields, validates actual parent and
existing identity, and removes hidden native fields before release. POST 200/201
and PATCH 200 are supported; DELETE projection is not. Input-field permission is
NOT evidence that all native output fields are public. Native schema/payload
privacy must be reviewed for each application capability.

Without a binding denial policy, an explicitly admitted metadata 404 preserves
its bounded native body/status and allowlisted headers with no-store; it is not
a write attempt. A lookup binding may append `denialResponse` after `invariants`:
an explicit 404 status with a duplicate-free JSON object body of at most 4096
bytes; 404 must be declared in response.errorStatuses. This opted profile renders
the SAME configured body bytes, JSON content type and no-store headers for both
a well-formed foreign-parent lookup and an admitted missing-record lookup 404.
It forwards no extra native 404 headers, preventing a body/header existence
oracle. Empty scope, create-parent denial, malformed proof, expiry and dependency
failures are not mapped to this response. Other metadata failures fail closed.
Final admitted native write errors also retain their body/status
and no-store. After write dispatch, transport, body or response-validation
failure is `unknown_outcome`, not proof of rollback; Exposure does not retry.

These are the declared NORMAL-WRITER rules, not a general atomic preflight/update
guarantee. Trusted offline administrator reparent/custom-ID restoration is
outside the end-user contract and must not race live requests. No new business
immutability rule or database constraint is implied. A mutable normal-writer
domain needs a different protocol.

Application qualification remains explicit. In particular, foreign-parent versus
nonexistent status/body behavior must match the reviewed original API without
introducing an existence leak. Unconfigured foreign-parent denial and native
not-found forwarding are not, by themselves, that application proof. The opted
profile's configured native JSON status/fields must match the original API;
its normalization must be qualified by exact public body bytes and headers.
Do not run an old header-json/context catalog against an ordinary backend or
claim historical adapter results qualify the new policy.
