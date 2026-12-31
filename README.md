# Exposure

Exposure is a fail-closed HTTP policy-enforcement point. In capability mode it
proxies one configured upstream origin using a pinned, versioned Grant catalog.
Business data, authentication services, and management APIs use the same catalog
plumbing; no service-specific data adapter or compiled plant operation exists.

## Authentication and authorization

| Capability | Request flow |
|---|---|
| `public_authn` | Credential-free, rate-limited request to the configured auth upstream; no per-request Grant decision. The upstream authenticates the user and issues its native response/token. |
| `authorized`, `forward-user` | Grant validates the identity and authorizes the bound request; Exposure forwards the user's bearer to the configured upstream. |
| `authorized`, `service-token` | Grant validates the user's identity and authorizes the bound request; Exposure replaces the upstream Authorization value with its server-owned credential. |

Exposure is an IdP-agnostic policy-enforcement point (PEP). It accepts a
standard `Authorization: Bearer <token>` credential without parsing
IdP-specific JWT claims, sends the original token and its digest to Grant, and
proxies the request only after verifying a bound, unexpired allow decision.
Grant remains the authority for token validation and authorization.

Auth upstreams are ordinary providers. Their `public_authn` routes are explicitly
registered method/path contracts with bounded query/body/response policies and
allowlisted headers/statuses. Bodies and admitted native statuses are preserved.
These routes reject Authorization, Cookie, alternate credentials and token query
parameters; this is not a general OAuth/browser-session proxy. All login and
protected responses are `Cache-Control: no-store`, including native errors.

Login skips `/decide`, **not the catalog control plane**: Exposure must fetch and
verify a pinned, unexpired catalog from Grant before serving any capability.
An expired or missing catalog fails closed. Each instance has one fixed origin;
clients and JWT issuer claims cannot choose it.

A `service-token` instance cannot enable `public_authn`. Use separate instances
for an auth service and a privileged data service, each with its own origin,
provider/PEP identity, catalog digest, listeners and deployment credentials. A
`forward-user` provider may expose both credential-free login and protected APIs
when its reviewed catalog permits them. Do not change upstream auth collections
or add private business endpoints to satisfy Exposure.

### Organization context

Protected capabilities require a Bearer credential and, by default, one nonempty
`X-Organization-ID`. A capability can explicitly set
`organizationContext: "optional"` to allow an absent organization header while
still requiring the full bound Grant decision. This is provider-independent:
Exposure has no provider/action/path whitelist. A supplied organization is never
silently stripped; it goes to the PDP and is forwarded upstream only when the
catalog header allowlist permits it. Empty or duplicate headers are rejected.

Omitting the policy means `required` and preserves old digests. Explicit policies
are digest-bound and valid only for `authorized` capabilities. Management fixture
onboarding routes now opt in as catalog data. Existing publishers must implement
the [organization-context producer contract](docs/organization-context.md)
before those new catalogs can be deployed; old catalogs no longer receive a
hidden management exception.

## Capability configuration

### User authorization (wire version 2)

An explicitly configured Grant user PEP publishes both `authorizationMode:"user"`
and a positive int64 `pepPolicyRevision` in its catalog envelope. Exposure sends
`wireVersion:2` and that revision on every decision and requires the exact echo.
These envelope fields do not change catalog or capability digests: they rely on
the authenticated private Grant transport and decision binding. Never infer the
mode from a token or retry an executed request with a refreshed policy.

Exposure does not parse JWT claims locally or require provider-specific
credential-mode environment variables. It forwards the original
`Authorization: Bearer <token>` credential and `providerCredentialDigest` to
Grant, which validates the token, membership, and RBAC online and returns the
authoritative `providerSubject`, `providerAudience`, and `principalDigest`.
Missing mode/revision means legacy application mode, which omits the v2 fields.
Explicit policy rollback is a Grant private CAS operation with a new revision.

The CI candidate artifact `exposure-linux-amd64-<source SHA>` contains `exposure`
and `exposure.sha256`. Run the binary without arguments (container entrypoint
`/exposure`) with the existing capability configuration below. Candidate unit
tests use a stub PDP and do not prove real Grant authorization or Goauthy login.
Real Grant/Exposure tests must separately establish applications=0 allow,
revocation denial without another upstream call, forged credential denial and
legacy behavior. Existing 5-second decisions do not promise cancellation of
already-running operations.

Set `EXPOSURE_PROXY_ENABLED=true` and supply:

- `EXPOSURE_GRANT_LEARNER_URL`: fixed Grant HTTP(S) origin when gRPC is not configured. With gRPC configured, this is optional and is not a fallback.
- `EXPOSURE_PROVIDER_ID`, `EXPOSURE_PEP_CLIENT_ID`: registered identities.
- `EXPOSURE_PROVIDER_ORIGIN`: fixed provider HTTP(S) origin.
- `EXPOSURE_EXPECTED_CATALOG_DIGEST`: reviewed active catalog digest.
- `EXPOSURE_GRANT_APP_AUTH_KEY`, `EXPOSURE_AUTHN_LIMITER_KEY`: server secrets.
- `EXPOSURE_PROVIDER_AUTHORIZATION_MODE`: `forward-user` or `service-token`.
- `EXPOSURE_PROVIDER_TOKEN_FILE`: private file containing the complete raw
  upstream Authorization value, required only for `service-token` mode.
- `EXPOSURE_OAUTH_PROTECTED_RESOURCE_METADATA_URL` (optional): RFC 9728 OAuth
  2.0 Protected Resource Metadata URL advertised in `401` responses as
  `WWW-Authenticate: Bearer resource_metadata="<url>"` (requires `https://`,
  except literal loopback `127.0.0.1` / `::1`; omitted defaults to `Bearer`).

For an isolated loopback-only business unary gRPC proof, set
`EXPOSURE_BUSINESS_GRPC_FILE` to a startup-only JSON file. This opt-in requires
the gRPC learner. The
closed JSON object contains `listen`, `upstream`, `catalogDigest`,
`maxMessageBytes` and `methods`. Each method contains `capability` with the
exact Grant business capability fields and `descriptor` with the base64-encoded
exact FileDescriptorSet bytes. The file is limited to 2 MiB and is not reloaded.
Both addresses must be literal loopback addresses with nonzero ports. Loopback
restricts network reachability; it is not authentication and does not protect
against other processes or containers sharing the network namespace.
The operator must review that each fixed resource authorizes the whole RPC.
The experimental upstream receives no Bearer or other credential, and this is
not a production authentication or public TLS solution. A caller must supply a
deadline no longer than `EXPOSURE_DEPENDENCY_TIMEOUT`. With this opt-in,
readiness also requires a fresh validated business catalog matching the fixed
method allowlist, fetched from the learner on each probe using the dependency
timeout; it does not prove upstream service health.

For an isolated server-streaming proof, set `EXPOSURE_STREAM_GRPC_FILE` to a
startup-only regular JSON file. It is disabled by default and requires proxy
mode, a gRPC learner.
The closed object requires `scope: "single-object"`, `listen`, `upstream`, `method`, `descriptor`,
`descriptorDigest`, `organization`, `action`, `resourceType`,
`resourceSelector`, `selectors`, `fixedSelectors`, `maxWireBytes`, and
`maxFrames`. The descriptor is a base64-encoded serialized FileDescriptorSet;
its exact digest and server-streaming method are checked at startup. Selectors
are singleton metadata keys accepted only from the trusted colocated caller;
the named resource selector supplies the Grant resource ID, and at least one
other selector must have a fixed value in `fixedSelectors`.

The file is bounded to 2 MiB and is not reloaded. Both addresses must be literal
loopback addresses with nonzero ports. The listener and its upstream are
plaintext; all processes in the shared network namespace must be trusted.
Loopback is not peer authentication. The caller supplies a deadline of at most
three seconds, one request message (at most 4 KiB), and EOF. The relay limits
each encoded response frame to 64 KiB plus 1 KiB overhead, total encoded
response bytes to the configured `maxWireBytes` (at most 256 KiB plus 16 KiB
overhead), and frames to `maxFrames` (1–4096). A pilot may configure five
frames. The trusted upstream adapter, not this generic relay, verifies raw
content size and integrity before emitting its first frame. The relay sends no
user Bearer, organization, or Grant key to that adapter. It checks Grant once
before opening the upstream; revocation after admission affects the next call,
not the transfer already admitted. This policy is only for a single verified
object, never a multi-object stream. The operator must pin the reviewed exact
method, descriptor and fixed loopback upstream to a separately verified,
service-owned single-object adapter. The scope field is an assertion, not
proof of adapter semantics or executable identity. Configuring any other
compatible multi-object service would not automatically protect its objects.
The trusted adapter must verify the entire object and its published identity
before emitting any frame. It must bind the returned object to the exact
resource selector authorized by Grant and reject conflicts with the request
body. `/readyz` retains its existing HTTP
readiness meaning and does not indicate stream readiness. When enabled,
`/stream-healthz` indicates only whether the stream listener is serving; it
does not prove Grant batch-method support, adapter health, or authorization.
Before operational enablement, pin a compatible Grant source and image and run
an authenticated functional smoke test in the intended scope. An unimplemented
batch method fails closed. No production TLS, ingress
authentication, or safe cross-Pod topology is provided by this pilot.
Do not use host networking, expose either loopback endpoint through a Service,
or add untrusted sidecars or debug containers. Direct access to the underlying
storage service must be blocked separately before any pilot cutover.

Both origins use the same neutral validator. Operations configuration selects
their complete address, scheme and port at startup; no service name, Kubernetes
suffix, network range or service-specific port is required. Canonical lowercase
DNS names (including single-label Docker service names), IPv4 and bracketed IPv6
are accepted. Ports may be omitted or explicitly set to decimal 1–65535 without
leading zeroes. Credentials, paths (even `/`), queries, fragments and noncanonical
host spellings are rejected. Request headers, paths and catalog entries cannot
override either configured origin.

`https://` retains normal certificate trust and DNS/IP identity verification.
`http://` explicitly opts into plaintext transport; no additional flag is needed.
Deployment owners control endpoint ownership, trust roots and network access.
DNS alone does not establish endpoint ownership. Runtime clients ignore proxy
environment variables and never follow redirects, including cross-origin or
HTTPS-to-HTTP redirects. Forwarding headers are not trusted identity or routing
input. Exposure's own listener remains plain HTTP; outbound HTTPS does not change
that separate ingress contract.

Exposure intentionally depends on Grant's catalog and PDP protocol. Grant is the
authority for business allow/deny decisions; Exposure validates the transport,
catalog, request and decision bindings and enforces the result. This dependency
does not create service, provider, path or action exceptions: every `authorized`
capability uses the same Grant checks. `public_authn` is an explicit catalog
protocol mode, not a service-name exception. See the
[organization-context contract](docs/organization-context.md) for optional context
and deployment compatibility requirements.

See [generic auth configuration](deploy/generic-auth.env.example) and
[internal provider scope](docs/internal-provider-scope.md).

`EXPOSURE_DATA_ADDR` and `EXPOSURE_ADMIN_ADDR` must differ. Size, timeout and
concurrency limits have fail-closed defaults in `internal/config`.
`EXPOSURE_PUBLIC_AUTHN_GLOBAL_*` and `EXPOSURE_PUBLIC_AUTHN_PEER_*` token buckets
are per-process, not cluster-wide quotas. Peer entries expire after one hour;
the bounded 4,096-entry map evicts its deterministic least-recently-used entry.

## Dual PDP modes & separated builds

Exposure ships as two separated builds sharing the same PEP runtime:

| Variant | Build command | Container target / tag | PDP mode |
| :--- | :--- | :--- | :--- |
| **External / Sidecar** (default) | `go build ./cmd/exposure` | `docker build --target external .` (`:<tag>`) | Remote/sidecar Grant (`EXPOSURE_GRANT_LEARNER_URL` or `EXPOSURE_GRANT_GRPC_TARGET`); zero Grant/Rhiza dependencies in root `go.mod`. |
| **In-Process (`pkg/pdp`)** | `(cd cmd/exposure-inprocess && go build .)` | `docker build --target inprocess .` (`:<tag>-inprocess`) | Embeds `github.com/mrchypark/grant/pkg/pdp` directly (`EXPOSURE_GRANT_PARTITION_*`, `EXPOSURE_JWT_*`). |

Running the external binary with `EXPOSURE_GRANT_PARTITION_ENDPOINT` configured
fails closed at startup with an explicit error directing operators to the
`exposure-inprocess` build.

### High-speed per-record list authorization (Tier 0 / 1 / 2)

For `GET` list capabilities with `recordScope`, Exposure preserves the public
list URL and executes a 3-tier adaptive plan across both in-process and sidecar
modes:

- **Tier 0 (`containerAllowed` / `Empty`)**: pushes only `tenantField="<verifiedOrg>"`
  (0 IDs) when container-level access is granted, or short-circuits empty scopes
  with a synthetic empty envelope when `responseEnvelope` is configured.
- **Tier 1 (`query_grammar`, `1..250` IDs)**: renders compact `fexpr`
  (`id="a"||id="b"`) via `FilterGrammar`, decoupling client filter clauses
  (`<= 64`) from `maxIds` (`<= 250`).
- **Tier 2 (`response_filter`, `overflow: true`)**: streams upstream batches
  filtered via in-process `ScopeSnapshot.IDSet` / `UserBatchCheck` or sidecar
  `BatchCheckProviderUser` (plus Mode 2B bounded chunked k-way merge when
  single-tenant), never leaking unfiltered upstream `totalItems` (emitting
  `totalItems: -1, totalPages: -1` + `X-Exposure-Total-Skipped: true` on
  `totalOverflowMode: "sentinel"`).
- **`?expand=` redaction (`unauthorizedPolicy: "omit"`)**: strips only
  unauthorized expanded child objects while preserving authorized parent rows.

## Optional event sink

Exposure supports an optional, non-blocking, fail-open asynchronous HTTP batch
event sink for both HTTP capability requests and unary business gRPC calls.
When `EXPOSURE_SINK_URL` is unset, the sink is completely disabled with no
background goroutines or memory allocation.

- `EXPOSURE_SINK_URL`: canonical HTTP(S) endpoint receiving `POST` JSON batches (`{"events":[...]}`).
- `EXPOSURE_SINK_TOKEN` / `EXPOSURE_SINK_TOKEN_FILE`: optional Bearer token (mutually exclusive; omit both to send without `Authorization`; requires `https://` unless targeting literal loopback).
- `EXPOSURE_SINK_KIND`: event `kind` value (default: `audit`).
- `EXPOSURE_SINK_METHODS`: comma-separated HTTP methods to emit on completion, or `*` alone (default: `POST,PUT,PATCH,DELETE`).
- `EXPOSURE_SINK_INCLUDE_DENIES`: emit PEP `401`/`403` HTTP authorization denials and `Unauthenticated`/`PermissionDenied` gRPC denials regardless of method (default: `true`).
- `EXPOSURE_SINK_BUFFER_SIZE`: bounded in-memory queue size (default: `1024`, `1..65536`).
- Upstream `2xx` response metadata headers (stripped from client responses, sanitized into emitted sink events):
  - `X-Exposure-Resource-ID`: overrides `source_ref.resource_id` (e.g., newly created asset/record ID on `POST`).
  - `X-Exposure-Resource-Type`: overrides `source_ref.resource_type`.
  - `X-Exposure-Resource-Mime`: populates `summary.resource_mime` (canonical MIME media type, parameters stripped).
- `EXPOSURE_SINK_BATCH_SIZE`: max events per batch POST (default: `64`, `1..1000`, must not exceed `EXPOSURE_SINK_BUFFER_SIZE`).
- `EXPOSURE_SINK_FLUSH_INTERVAL`: periodic flush interval (default: `1s`, `10ms..1m`).
- `EXPOSURE_SINK_TIMEOUT`: per-batch HTTP delivery timeout (default: `5s`, `100ms..1m`).

Slow, unavailable, or 5xx sink responses and full buffers never block or delay
PEP responses; drops and delivery failures are counted and exposed on the admin
listener at `GET /sink-stats` when enabled. On graceful shutdown, Exposure
drains and flushes buffered events within `EXPOSURE_SHUTDOWN_TIMEOUT` after
in-flight HTTP and gRPC requests complete; an incomplete flush is logged without
failing process exit. Events record only Grant-verified `org_id` and `actor`
identities, validated workspace path captures (`workspaceId`/`workspace_id`/`workspace`),
and sanitized correlation headers (`X-Attempt-ID`, `X-Causation-Event-ID`).
Events never include raw request/response bodies, credentials, cookies, or raw
query strings.

## Verification

The coordinated real-Grant `TestExposureOrganizationContextE2E` run passed all
15 cases under `-race` with `EXPOSURE_SOURCE_DIR` set to this checkout. It uses a
PocketBase auth-refresh HTTP fixture, not live Goauthy or IED. See the
[integration evidence and coordinated rollout requirements](docs/organization-context.md#verified-integration-evidence-and-limits).

```sh
git diff --check
sh ./deploy/verify-runtime-tools.sh
go test -count=1 ./...
go test -count=1 -race ./...
go vet ./...
go build ./...
docker build --check .
```

# Grant learner gRPC transport

The HTTP capability proxy can opt into a native gRPC learner connection with
`EXPOSURE_GRANT_GRPC_TARGET=host:port`. With no target the existing HTTP
learner remains unchanged.
Plaintext is allowed only for literal loopback addresses. Other addresses
require both `EXPOSURE_GRANT_GRPC_CA_FILE` and
`EXPOSURE_GRANT_GRPC_SERVER_NAME`; TLS certificate verification remains on.
The configured dependency timeout applies to each call. There is no gRPC to
HTTP fallback or application-level retry. grpc-go may transparently retry an
attempt known not to have reached the server application.
