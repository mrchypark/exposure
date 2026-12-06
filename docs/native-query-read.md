# Native query membership and Exposure-owned READ projection

The native query transport is READ-only. The shared projection policy also
supports the constrained root writes described below. Neither feature removes
or reinterprets existing fexpr, header-json or credential adapters. The
backend receives its ordinary GET query and server-owned service credential,
not an authorization-context header. The separate `pep-mutation` policy owns
write preflight; native-query membership never enables writes by itself.

## Native membership

A reviewed capability sets `recordScope.transport: "native-query-membership"`,
`grammar: "fexpr"`, the existing filter/row/query/projection roles, and these
additional fields in typed order:

- `scopeParameter`: reserved server-only query parameter; caller spellings,
  percent-encoded aliases and duplicates are rejected.
- `scopeReference`: one fixed catalog-owned native identifier reference naming
  that parameter. No backend request macro is hardcoded in common code.
- `tokenLength`: configured fixed byte width, between 1 and 256.
- `tokenFormat`: `lowerAsciiAlnum`; only lowercase ASCII letters and digits.
- `maxExpressions`: total generated plus client leaves, between 2 and 200.
- `maxEncodedURLBytes`: full outgoing serialized URL ceiling.

The sorted unique receipt IDs and JCS ordered-ID digest are validated before
constructing `|id1|id2|...|idN|`. The complete carrier is sent in ONE ordinary
query, never split into independently paged scopes. The native filter is:

```text
(rowKey != "" && scopeReference ~ rowKey) && (admitted client filter)
```

The nonempty check and containment consume TWO leaves: a 200-leaf native budget
permits at most **198 client leaves**, not 199/200. Decoded filter bytes, encoded
URL bytes, scope count/bytes, response bytes and receipt expiry are separate
fail-closed limits. Empty scope uses `(1 = 0)`, never empty containment.
Native sorting, totals, pagination and JSON query behavior remain backend-owned.
Exposure never fetches all rows, emulates SQL, repairs totals, or merges scope
pages. Incoming text query limits remain unchanged.

**Stored candidate domain is a deployment prerequisite.** Scope token validation
alone is insufficient: an empty/short candidate can match a substring, wildcard
characters can broaden native pattern matching, and mixed case can match under
case folding. Every stored candidate must have the configured fixed-width
lowercase-alphanumeric domain through a verified existing source invariant or
proven native guards. The generated nonempty guard handles optional empty
references only when the backend's native null/empty semantics are qualified.
Array/multi-relation/non-string keys are not qualified by this contract.
Response membership rejection cannot repair incorrect native totals. No new DB
constraint is assumed or authorized here.

## General response projection

`responseProjection` is independently available on authorized GET/body-none,
service-token capabilities, including constant-action views with no recordScope.
It excludes batch and expansion response authorization. With explicit request
field constraints it also supports JSON POST/PATCH root success responses:
`recordPointer: ""`, no list pointer or envelope fields. DELETE/list/nested write
projection is rejected. POST accepts projected 200 or 201; GET/PATCH use 200.
Typed field order is:

1. `recordPointer` OR `listItemsPointer`: exactly one is present, never null.
   Root record uses `recordPointer: ""`; lists select one top-level array member.
2. `fields`: sorted unique public field paths, both whitelist and default.
   A granted object root also permits explicit ordinary descendant selection
   (for example, `metadata.address`); a child never grants an ancestor. Paths
   traverse objects only, not arrays. Selecting a root grants its entire value.
   Wildcards, functions and modifiers are not admitted.
3. `internalScopeField` (optional): required and equal to rowKey for native
   membership. Without scope, when set it requires a pathSegment resource and
   must equal that checked receipt resource ID. Omit for constant-action views.
4. `envelopeFields` (optional): for lists, the sorted exact allowed native
   envelope key set, including the selected array member.
5. `queryParameter` (optional): native/client projection query name; falls back
   to recordScope.projectionParameter. Both names, when set, must agree. Without
   either name, Exposure enforces the default on the response without inventing
   a backend parameter.

Omitting client selection NEVER exposes the native full record. Explicit
selection must be a granted path or its ordinary object descendant. A configured internal proof field is
fetched but removed unless it is explicitly public and selected. On HTTP 200,
Exposure buffers bounded JSON, checks identity/membership and envelope shape,
then copies only selected/default native values. Numbers retain JSON precision;
no local JSON-query/sort semantics are introduced. Invalid scope/shape rejects
the entire response, never selected rows. Stale representation validators and
length/range/encoding headers are not forwarded after projection. No authorizer
metadata or non-native fields are added. Protected responses retain no-store.

For a scoped write, the internal parent must equal the actual checked body or
lookup parent, and an existing identity must equal the preflight identity.
Native generated create IDs are checked against the configured token domain.
Public write response fields must be explicitly reviewed; native full records
are not assumed public merely because write input fields were admitted.
After a constrained write is dispatched, transport/body/response validation
failures return `unknown_outcome`, never a rollback assertion or retry. Native
admitted error responses remain native. See [constrained mutations](pep-mutation.md).

Outside the projected success statuses, existing status admission applies: declared native error statuses
(such as 400/404) preserve their admitted body/status and no-store; unexpected
statuses fail closed. Success projection is not applied to native errors.
Deployments must review their admitted native error bodies. No broad new error
sanitization or legacy behavior change is implied.

Client filter/sort macros and fields are constrained by existing record-scope
allowlists. Native and data-condition `allowedFields` may explicitly declare
ordinary dotted object paths. Each filter/sort identifier requires an EXACT
entry: declaring an object root does not grant descendant filter access, unlike
projection selection. Wildcards, macros, modifiers and functions remain denied.
Row keys, carrier-reference segments and mutation selectors remain root
identifiers. The backend/catalog owner must qualify the declared JSON leaves;
Exposure neither traverses JSON for filtering nor emulates native semantics.
Projection without scope does not invent filter/sort/publication
roles: view/publication query guards still require their own reviewed contracts
before deployment.

## Data criteria

Optional `dataConditions` follows responseProjection in the capability wire.
It maps explicit literal/query/request-time scalars to grouped native predicates
and checks the same resolved values on the original success payload. Capture
request time once. Criteria fields are fetched internally and stripped unless
selected as public output. List violations reject the whole response; no rows,
totals or pages are repaired. A root policy may declare a constant 403/404 denial
body, including an application-compatible publication 404. Admitted native
errors bypass criteria and preserve their original body/status/no-store.

Native membership `contextParameters` stays empty. Extra ordinary text query
parameters are admitted only when explicit query-source rules consume them;
there is no ignored or blanket context role. One criterion plus two scope leaves
leaves at most 197 client leaves under a 200-leaf budget. All scopes, client
predicates and criteria share the complete filter-byte/expression budgets.
`dataConditions.sortParameter` optionally names the signed client sort role,
using `allowedFields` (or the scope allowlist) and the existing comma-separated
field sort validator. It falls back to recordScope.sortParameter; when both are
set they must agree. Native ordering, including multi-field descending order,
is preserved; no private fields, macros or modifier syntax are admitted.
Without recordScope, only these explicit filter/sort/projection/criterion roles
and independently declared uint/bool paging are admitted.

An optional query declaration may append `omitFromUpstream: true` for a bounded,
nonrepeated, optional routing hint with no backend semantics. Its full original
value remains receipt-bound; only the private backend hop drops it after allow.
It cannot overlap any filter/sort/projection/paging/carrier/criterion/resource
selector role. Duplicate, case-aliased and encoded hint-key aliases fail closed.

## Digests and verification

New recordScope fields append after projectionParameter; responseProjection
appends after capability.organizationContext. All new policies are optional and
omitted for existing capabilities; old typed catalog digests remain unchanged.
New pointer nulls, case aliases and duplicates are rejected. The shared fixture
`internal/capability/testdata/pep-only-read-capability.json` fixes typed field
order and contract/catalog digest expectations for the Grant counterpart.
New raw rule/default/denial metadata is normalized as semantic JSON with exact
numbers and sorted object keys. NEW raw typed metadata explicitly uses JSON
`\u2028`/`\u2029` escapes; contract JSON uses semantic UTF8 separators. This
does not depend on whether the Go JSON engine preserves or re-escapes raw bytes.
Actual Grant HTTP frames cover HTML escaping,
Unicode separators and literal backslash-u values for both digest products;
legacy typed field order and omitted-policy digest vectors remain unchanged.

Unit/integration tests use ordinary bounded local HTTP fixtures, full checked
Grant receipts, 1080-ID carriers, six precomputed native pages, projection-only
views/details, native errors, configured widths and negative budgets/identities.
They qualify Exposure's mechanics, not another backend's SQL implementation.
Actual native 1080+1080/filtered-total534 behavior, candidate-domain/schema
invariants and real HTTP path size limits require the coordinated backend proof.
