# Verified credentials and privileged backends

Set EXPOSURE_CREDENTIAL_MODE=verified and EXPOSURE_CREDENTIAL_VERIFIERS_FILE to a
JSON array of deployment-local profiles. Exactly one profile must match. The
original user token is authenticated before the existing trusted Grant decision
wire is used; only its digest is sent to Grant. Authentication is not added to
Grant. Principals are an explicit namespace prefix plus the verified subject;
map the exact value to business profiles, never email or an administrator ID.

An OAuth profile uses algorithm=EdDSA, headerType=JWT (or its exact configured
value), subjectClaim=sub, subjectPrefix, exact claims map (issuer, azp and token
type as required by the issuer), audiences, onlineAudiences, requiredScopes,
jwksURL, onlineMode=introspection, onlineURL, clientID and clientSecretFile.
clientClaim defaults to azp and can be explicitly configured. Current signature
support is Ed25519, not every JWT algorithm. All expected types and provider
claims are profile data.

Every request checks signature against the fixed JWKS URL, expiry and optional
nbf/iat, then RFC7662 introspection using confidential client Basic auth. Require
active=true and exact subject/client/expiry/scope-set binding. onlineAudiences is
a nonempty pinned subset of the JWT audience set, and must exactly match the
online response. If an issuer exposes different JWT and introspection audience
sets, configure both sets explicitly. No cache or redirect is used.
Only HTTPS or loopback HTTP endpoints are accepted; caller claims cannot choose
URLs. Three-second total verification and 64 KiB response bounds apply. Duplicate
JSON keys, ambiguous profiles, critical/unencoded JWT headers, cookies, token
query parameters and spoofed identity headers are rejected.

A bearer-json profile delegates original-token signature/current-state checks to
a fixed endpoint: algorithm=HS256, headerType=JWT, subjectClaim, subjectPrefix,
exact claims selectors, onlineMode=bearer-json, onlineURL,
authorizationScheme=raw or Bearer, responseSubjectPointer (JSON Pointer) and
optional responseEquals pointer-to-string mapping. Exposure POSTs {} and binds
the returned subject/assertions; returned tokens are discarded. That endpoint
must reject expired/disabled temporary accounts. Token expiry alone does not
establish current account/business validity. An auth-refresh endpoint without
that enforcement is insufficient for temporary credentials.

Claim selectors and response assertions require nonempty expected strings;
missing fields never satisfy an assertion. Response selectors must be valid
JSON Pointers. Invalid profiles fail startup rather than weakening checks.

The upstream mode is independent:

- service-token reads the existing EXPOSURE_PROVIDER_TOKEN_FILE. After a full
  Grant allow/receipt check, the raw per-backend credential replaces Authorization.
- trusted-identity uses no provider token. After allow, forward only server-owned
  X-Grant-Gateway-Key/Subject/Client-ID, without Authorization, to the fixed
  private upstream. Native Grant management reauthorizes; no operational master
  belongs in Exposure. Use separate private listeners/origins to avoid recursion.

Catalog request.authorization must match the mode. Verified mode requires a
trusted gateway key of at least 32 bytes. `EXPOSURE_TRUSTED_AUDIENCE` supplies the
provider credential audience; `EXPOSURE_TRUSTED_CLIENT_ID` supplies the gateway
client identity sent to Grant and the trusted upstream. The current trusted
Grant wire authenticates the receipt audience from that client ID, with no
independent authenticated audience transport. Verified mode therefore requires
these effective values to match and rejects a split at startup; it does not
conflate or redefine the existing trusted-mode options. Their default remains
`gateway` (client ID falls back to the audience). Token `audiences` and
`onlineAudiences` remain independently pinned issuer checks. Configure the
gateway identity consistently with Grant. Login uses a separate auth provider/catalog; bootstrap/ops are not
published. Responses retain no-store. Credentials and tokens are never logged.

## Scoped adapter protocol

EXPOSURE_AUTHORIZATION_CONTEXT=true is only for a reviewed service-token adapter.
Every authorized backend hop receives server-generated X-Authz-Scope raw JSON:
schemaVersion1, subject, actionId, resourceType, resourceId, method, path,
rawQueryDigest, bodyDigest, requestBinding, expiresAt and optional ids/scopeDigest.
Incoming caller scope headers are rejected; catalog forwarding cannot admit
them. Context subject equals the checked Grant providerSubject. Backend audits
must resolve that exact principal, not the backend service account identity.

Path is the escaped path. Digests are sha256:lowercasehex; rawQueryDigest hashes
exact raw query UTF8 bytes and bodyDigest hashes actual body bytes. Binding is
Grant's echoed random nonce, not a client-supplied value. Expiry is bounded by
both the verified credential and the five-second receipt.

List catalogs can opt into recordScope transport=header-json,
scopeHeader=X-Authz-Scope, grammar=json, with existing filter/row/query fields.
The full sorted unique IDs are returned in one bound Grant receipt.
recordScope.digest is SHA256(JCS ordered ID array), mandatory for this transport.
No OR rewrite or independent policy-page snapshots occur. Empty list IDs are []
and must mean zero rows; single-object context omits IDs and carries checked
resourceId. Existing fexpr wire/digests and 199-ID budget remain unchanged.
An authorization-context instance rejects fexpr scope catalogs: that transport
rewrites the query and cannot use this original-query-bound adapter protocol.

Budgets: maxIds<=5000, serialized scope<=48 KiB, context<=60 KiB, decision
JSON<=64 KiB. Overflow fails closed with 502 dependency_unavailable before backend calls,
never truncates. Count5000 does not guarantee every ID length fits. Deployment
must verify actual serialized header bytes against backend limits.

The private backend must require its administrator credential and check context
method/path/query/body/expiry/action/resource. Apply row scope BEFORE client
filter/sort/count/global pagination, and enforce response projection/query field
allowlists in that adapter. fields is not a field ACL. Do not publish privileged
native collection/expand/file/write/batch/realtime routes without enforcement.
This header is trusted only on the private authenticated hop; exposing that
backend would bypass the authorization boundary.

Unit HTTP stubs prove enforcement mechanics, not real identity-provider, Grant
or backend integration. Application-owned integration tests must establish
actual login/revocation/current account state, scoped rows plus decoys, native
query/projection enforcement, paging/totals and cleanup.

## Startup and existing adapters

Profiles, credentials and the fixed backend origin are loaded at startup, not
selected by caller claims. Restart to apply changes. Verifier JSON is limited
to 64 KiB and 1–16 profiles. `EXPOSURE_PROVIDER_AUTHORIZATION_MODE` is explicit;
no failed verifier or backend mode falls back to another authority.
`EXPOSURE_AUTHORIZATION_CONTEXT` defaults to false. Header-json catalogs require
it and service-token mode; it cannot be combined with trusted-identity mode.

`EXPOSURE_MAX_REQUEST_BYTES` defaults to the response limit and cannot exceed it.
`EXPOSURE_MAX_RESPONSE_BYTES` defaults to 4 MiB. A reviewed deployment needing
larger payloads must set both limits explicitly, for example 8 MiB requests and
16 MiB responses. Catalog responses exceeding the configured ceiling are rejected;
request bodies remain bounded by both the catalog and runtime ceiling.

These new mechanisms are provider-independent. Existing optional `rauthy`,
`goauthy`, `pocketbase` and `trusted` modes are unchanged; they are not replaced
or silently upgraded to verified mode. Unset new scope fields preserve existing
catalog serialization/digests. Concrete application catalogs, credentials and
identity-provider/backend integrations belong in application-owned examples and
tests, not in this common protocol.

### Declared projection and native adapter syntax

A scope policy can optionally set projectionParameter to the reviewed text query
parameter used for field selection. It is serialized last and omitted when
unset, preserving legacy policy digests. The parameter must be optional,
nonrepeated and distinct from filter/sort/pagination/expansion roles. Requested
CSV names must be in the policy's existing allowedFields; this is admission,
not a replacement for the backend's field ACL or SQL projection.

For header-json transport, Exposure bounds and binds the original filter/sort
query but delegates its native syntax and field resolution to the explicitly
reviewed private adapter. It does not translate or reinterpret that syntax with
the legacy fexpr renderer. The adapter must enforce its own native expression
and field/macro limits before querying. The original fexpr transport keeps its
existing parser, rewrite and budgets unchanged.

### Explicit legacy raw-JWT ingress

Profiles may set inputAuthorizationSchemes to ["Bearer","raw-jwt"] when an
existing client sends a compact JWT directly in Authorization. Omission keeps
Bearer only. This is independent of outbound authorizationScheme. Raw input
uses the same selected profile's signature/online/current-state and claim checks;
no alternative authority is tried. Basic, whitespace/control bytes, duplicate or
ambiguous credentials and invalid/empty/duplicate scheme configuration fail
closed. Keep OIDC profiles Bearer-only unless their reviewed contract explicitly
requires otherwise. Grant's credential digest uses the exact ORIGINAL header,
including the absence or presence of the Bearer prefix.

## Resolved organization context

An immutable capability may opt into `organizationContext: "resolved"`, allowing
verified callers to omit an organization header. Only a truly absent header is
eligible: empty, duplicate, whitespace, invalid UTF-8 and control-bearing values
are rejected. A supplied valid header stays unchanged and receipt-bound. Grant
resolves native membership contexts; Exposure does not choose a default or read
identity-provider roles. Union and capability digests, actual query/body/method/
path and header absence remain decision-bound. Verified credential expiry still
shortens the lease before forwarding. Required and explicit orgless modes retain
their existing meanings.

## Mixed service-token provider with original-user facade

An existing verified `service-token` provider can keep native read/write routes
and a read-only facade in the SAME catalog and Proxy instance. Optionally set
`EXPOSURE_FORWARDED_AUTHORIZATION_HEADER=X-Original-Credential` to a fixed
nonreserved X-prefixed deployment header AND
`EXPOSURE_FORWARDED_AUTHORIZATION_CAPABILITIES=directory.read,native.compose`
to an exact capability-ID CSV. Both are required when enabled; both unset changes
nothing. This option is valid ONLY for verified credentials with service-token
upstream authorization. The CSV is at most 33 KiB, with 1..64 unique nonempty IDs
of at most 256 bytes each; whitespace aliases and wildcards are rejected.
The existing `EXPOSURE_PROVIDER_TOKEN_FILE` still authenticates every backend
request through Authorization. No additional provider, ingress secret or catalog
authorization mode is needed.

ONLY startup-selected capability IDs receive the exact original Authorization
in this separate header, after original verification and the bound Grant receipt
check. Every selected ID must match exactly one enabled authorized service-token
GET with responseProjection in the pinned catalog; unknown, disabled, ambiguous,
non-GET or unprojected selections reject catalog admission. IDs compare exactly,
without case folding or wildcard matching. Static and dynamic projected GET
composition can be selected; unselected GETs, mutations and unprojected routes
do NOT receive it. Field visibility does not authorize credential forwarding.
This is deployment-owned credential transport, not a new Grant action policy.
Do NOT add the credential header to request.forwardHeaders: the native client
header safelist remains closed and unchanged. Visibility
still uses the verified namespaced original subject, never the backend service
identity. Header values
retain the original verifier's bounds (including Bearer/raw scheme); the static
512-byte provider-token-header value limit is not applied to the original bearer.

Caller-supplied instances, duplicates and Connection aliases are rejected. The
header is removed before server-owned injection, suppressed from all responses
even if catalog-forwarded, and credential-carrying facade hops never redirect.
Reserved identity, organization, scope, correlation and Grant/Exposure/forwarded
headers cannot be selected. All existing catalog/query admission and native
read/write behavior remains in force; this adds no email filter/sort permission.

The private facade uses its backend's native privileged authentication middleware
on Authorization (for PocketBase, RequireSuperuserAuth). It treats the separate
original credential as opaque and forwards it to the second verified Exposure;
it receives no Grant proof, gateway key, ACL interpreter or new JWT from this
feature. The backend owner must enforce native ingress authentication and prevent
direct public unmasked access. Second-hop trusted-identity plus provider app-key
configuration below remains independent and unchanged.

### Serving a subset of one immutable catalog

`EXPOSURE_ENABLED_CAPABILITIES` optionally selects exact capability IDs as a
startup CSV (at most 33 KiB, unique nonempty tokens of at most 256 bytes each).
Unset or empty preserves the existing ALL behavior. Whitespace, case aliases,
wildcards, duplicate IDs, unknown IDs, ambiguous IDs and disabled IDs are not
accepted. Underscores in native IDs remain valid. The number selected cannot
exceed the actual catalog length; there is no invented native catalog-count limit.

Both instances keep the FULL catalog and its original digest. Schema, contract
digests, full catalog digest, route conflicts and cross-capability metadata are
validated for ALL entries. Only selected routes enter the local routing index
and instance-specific upstream-mode, scope-transport and response-size checks.
Selected modes must still match. Unserved routes return 404 without a Grant
decision or backend dispatch; selected batches must also select every allowed
child. Forwarded-authorization IDs must be a subset of the serving selection.
Receipts remain bound to the original full catalog, never a sliced digest.

For a shared catalog containing service-token native routes plus a private
trusted-identity selector, the root selects the native IDs, while the selector
instance selects only its private POST capability ID. Provider IDs, actions,
catalog wire schema and permission namespace do not change. This startup choice
partitions serving; it grants no authorization and adds no upstream modes.

## Private native provider authentication

For a second verified Exposure instance fronting a private native Grant POST,
use `authorization=trusted-identity`, JSON body and the existing verified
profiles/gateway configuration. Set
`EXPOSURE_PROVIDER_TOKEN_HEADER=X-Grant-App-Auth-Key` and
`EXPOSURE_PROVIDER_TOKEN_FILE` to its fixed private provider app-key file. This
one reserved configured header is permitted only in verified trusted-identity
mode; a nonempty valid UTF-8 provider token of at most 512 bytes is required.
The existing writer independently adds gateway key, verified namespaced
subject and client ID; Authorization is removed. Configure the catalog to forward
`content-type` for JSON. These provider app credentials are independent of the
learner `EXPOSURE_GRANT_APP_AUTH_KEY`. Caller Grant/Exposure assertions and Connection
aliases are rejected, and configured-header backend hops never follow redirects.
Native Grant still owns action/resource binding and complete server-derived
selection authority; a coarse allow plus shared-org enumeration is insufficient.
The private caller must fix native `scope=static` for the checked detail resource
or `scope=full` for the complete checked row scope; public callers cannot choose
an arbitrary action/resource/scope tuple or supply authority IDs.

### Generic per-record visibility

Append the optional typed `fieldVisibility` array after `queryParameter`:

```json
{"recordPointer":"","fields":["contact","id"],"fieldVisibility":[{"field":"contact","publicField":"flags.public","subjectField":"identity.subject"}]}
```

There must be 1..64 entries in sorted unique target order. Each entry has exactly
`field`, `publicField`, `subjectField`, in that typed order; paths are ordinary
dot-separated projection paths, at most 512 bytes and 16 segments. Targets must
be exact entries in `fields`; allowed parent/descendant overlaps are rejected.
Catalog paths remain strict, without whitespace aliases. Unknown/duplicate/case
aliased keys and null entries/fields are rejected. The optional metadata follows
the existing capability/catalog digest and receipt path. Omission preserves old
wire contracts, static service-token reads and write projections.

For each raw record, before final projection, a target is visible only if its
configured public path is exactly boolean true OR its configured subject path
is a nonempty string equal to the independently verified **namespaced original
subject** (`subjectPrefix + verified subject claim`). Missing, null, scalar-parent,
array, object and other wrong-type helpers confer no visibility. A service
account, bare legacy ID, internal Grant ID or another realm's same bare ID cannot
stand in for that original subject. Dynamic policy is only for verified,
service-token GET capabilities. This policy is read-only; native
membership scope checks remain unchanged and cannot be bypassed by forwarding.

Upstream projection retains visibility/identity helpers until evaluation. Final
projection strips them unless explicitly allowed and selected. Gates also apply
to selected descendants of a target; envelope values and native JSON numbers
remain unchanged. Client comma selections trim whitespace around entries (e.g.
`id, name, conditions`), not within paths; duplicates remain invalid.

Visibility is not query admission. Application catalogs must reject unallowed
filter/sort selectors before dispatch, inspecting each OR arm where applicable.
This extension adds no global email filter/sort permission. Ordinary-user
public/self email masking is appropriate when the source manageRule is null;
other realms' rules do not create an exception. Cross-service native endpoint,
complete eligibility, imported identity mapping and deployment isolation require
separate integration qualification.
