# Architecture

## System boundary

AIxSec is a read-only management-plane and aggregate-telemetry scanner. It accepts the current Azure CLI identity, discovers the active cloud and tenant, collects permitted metadata, evaluates explicit controls, and writes local reports.

It does not own Azure remediation, identity governance, SIEM operations, incident response, model deployment, application testing, or content inspection.

## Components

| Component | Responsibility |
|---|---|
| `aixsec.collection.safety` | Allowlist Azure CLI commands, HTTP methods/paths, trusted hosts, pagination hosts, and aggregate KQL |
| `aixsec.collection.transport` | Azure CLI token acquisition, cloud endpoints, timeouts, Retry-After-aware retries, ARM/Graph paging, Resource Graph skip tokens, Log Analytics aggregate query decoding |
| `aixsec.collection.azure` | Subscription/resource/RBAC/PIM/Policy/cost/Monitor/Defender/AI/Sentinel/Graph collection with bounded independent I/O, deterministic aggregation, per-scope errors, and source manifests |
| `aixsec.collection.applications` | Projects exactly linked hosted clients independently of primary inventory, and separates ingress, HTTP settings, Service Connector targets and managed identity role context |
| `aixsec.assessment.evaluate` | Evidence-labeled control states, cross-control correlation, explicit automation boundaries, and structured status/control-specific operator guidance |
| `aixsec.assessment.models` | Evidence, finding, coverage, and report contracts |
| `aixsec.reporting` | Interactive offline HTML plus JSON, CSV, and ZIP output |
| `aixsec.cli` | Minimal-input Cloud Shell UX and offline fixture/demo mode |

## Data flow

```text
Azure CLI context
  -> cloud/tenant/subscription discovery
  -> read-only ARM / Microsoft Graph / Log Analytics calls
  -> raw snapshot + source manifest + coverage gaps
  -> deterministic evaluators
  -> OBSERVED / INFERRED findings
  -> local HTML / JSON / CSV / ZIP
```

### Hosted application and gateway evidence

After AI inventory and identity collection, the scanner joins exact AI targets to Service Connector references or directly scoped data roles on attached managed identities. It projects only the candidate app IDs and referenced Container Apps environments, in batches by assessed subscription. These reads do not expand scope or trigger AI service checks on applications.

APIM matches unique reported application hosts separately from direct AI hosts. The optional XML parser retains supported declarations with their scope, section and conditionality, not policy bodies. Findings and Landscape use the same retained evidence as `inventory.csv` (`hosted_application`, `linked_resources`, `ai_gateway_relationship`). The `findings.csv` columns are unchanged.

An incomplete prerequisite limits its affected coverage row. Missing application configuration leaves the relationship available for review, but cannot establish an inventory entry or a gateway host match. Partial application reads do not replace the primary AI inventory.

## Invariants

1. No Azure configuration mutation is allowed.
2. The active Azure CLI subscription and tenant are not changed.
3. No secret/key values, prompts, documents, model responses, or telemetry payloads are collected.
4. Missing permission, license, table, retention, health telemetry, provider, or pagination evidence cannot become `PASS`.
5. Every finding has labeled evidence.
6. A private endpoint does not imply isolation while public access remains enabled.
7. MFA registration does not imply MFA enforcement.
8. Defender plan registration does not imply protection or healthy detections.
9. A configured diagnostic route does not imply ingestion; shared-workspace data from another source is not credited.
10. Aggregate evidence uses one count contract: finite, nonnegative, integer-valued numbers that are not booleans, with positive values required for event credit. Route delivery, Entra/App ingestion, Sentinel rule inputs, and Sentinel health all reject malformed counts; health totals must reconcile, only explicit failure status contributes to normal failure counts, connector failure-summary events retain their documented exception, and skipped/failed/partial queries cannot pass. Known aggregate table lists use strict rather than fuzzy Kusto union resolution. Sentinel success also requires a completed matching workspace query, while rule input credit is limited to rule-instance requirements with explicit payload provenance and tables recorded as actually included in the completed scoped aggregate query; inventory eligibility alone is insufficient.
11. A healthy Sentinel rule does not imply useful detection if relevant source data is absent.
12. Saved Sentinel KQL is excluded; only aggregate built-in queries run.
13. Linked resources are associations, not proof of exclusive ownership or use.
14. Authentication registration is collected once per tenant report, but only targeted privileged-user fields are retained; registration never substitutes for Conditional Access enforcement.
15. Scanner coverage gaps, historical Activity Log operations, and historical sign-in denials retain distinct origins even when their safe classification is the same.
16. Every budget or anomaly assessment has a scoped `assessment_id`. Cards, Details, Review selections, JSON, and `budgets.csv` use that same identity; legacy rows receive a deterministic kind/scope/subject fallback rather than a display-name key.
17. Review state has one authoritative set. Individual and bulk changes update every visible count without rebinding persistent navigation actions or replacing the focused checkbox.
18. The offline report prints only the current rendered view/page and labels that boundary. Hidden or never-rendered views are not presented as complete print evidence.
19. Landing-zone evidence alignment owns an explicit area ID, mapping/exclusion metadata, exact distinct finding IDs, status counts, and interpretation. HTML, JSON, and CSV consume that authoritative roll-up rather than recounting it differently.
20. Principal identity and access decisions are separate contracts. A readable ARM object ID/type remains authoritative when an optional display name is absent; naming failure never changes the RBAC/PIM status.

## Failure and partial-result behavior

Each source records method, sanitized URL, scope, time, item/page count, and completeness. HTTP errors become coverage gaps. Pagination loops, Resource Graph truncation without a skip token, inaccessible central workspaces, absent `SentinelHealth`, and Log Analytics query failures mark the scan partial.

The report remains useful when some collectors fail, but absent findings must not be interpreted as safe until every relevant gap is reviewed.

Resource Graph inventory is a prerequisite for resource-level work. After independent inventory reads, only a listing interrupted by `NETWORK_ERROR` or `TIMEOUT` gets a deferred pass, and only with retries enabled. Each failed multi-subscription batch is split once; the deferred client has no additional transport retries. A complete list supersedes earlier pages for that scope, while two partial lists retain distinct IDs from the current scan. Unresolved subscription scopes limit dependent coverage and totals without counting the same gap again or suppressing independent reads. No previous scan is reused.

Connection interruptions raised before an HTTP status is available, or while reading a successful response, use the same bounded network retry policy. If retries are exhausted, the transport returns a safe `NETWORK_ERROR` to the owning collector; successful evidence is retained, the exact source and scope remain `UNKNOWN`, and independent reads continue to report generation. Once an HTTP status and headers are available, an unreadable error body never reclassifies the request as a network failure: 401 token refresh, 429/5xx retry, `Retry-After`, and final status propagation remain authoritative. Unrelated operating-system, progress, sleep, and programming errors remain fatal.

Successful earlier pages are retained when a later page is denied, throttled, malformed, repeated, or unsafe. The source and coverage manifests mark the collection partial; first-page failures remain distinct errors.

Each paged endpoint validates its required collection field and row shape.
Missing `value`/`data`, invalid rows, or malformed later pages are not treated
as successful empty reads. Valid earlier rows remain available with an
incomplete reason when the endpoint contract allows partial retention.

Explicit subscription selection is enforced inside the collector and skips tenant-wide management-group reads. Both explicit and all-accessible discovery then automatically include each exact readable, enabled, same-active-tenant destination subscription reached through an enabled diagnostic-log workspace route. Expansion runs to a normalized fixed point, handles cycles, and never includes unrelated, foreign-tenant, disabled, malformed, or unverified destinations. Default discovery compares Azure CLI and ARM visibility; a destination absent from that initial list can still receive one targeted safe subscription confirmation, while no visible subscriptions produces a coverage-only report rather than a false empty-tenant success.

Independent live reads use one bounded worker budget (16 by default, configurable with `--workers`; `1` is serial). PIM scope reads, missing role definitions, Azure Policy assignment/exemption reads, policy definitions, and shared initiative members use that same budget in dependency-ordered phases; they do not create nested pools. Each `nextLink`/skip-token chain remains serial, and no dataset is truncated to enable concurrency. Token refresh and progress output are single-writer/thread-safe. Results are merged in input order and source/gap manifests are normalized before reporting. Per-request timeouts, retries, and `Retry-After` behavior remain owned by the transport. One nested phase/batch progress state is active at a time: batches temporarily suspend and then resume their parent phase, preventing overlapping heartbeat writers or stale labels.

The collector labels each active read. The transport reports attempts, retry waits and received pages (including empty pages) to the same stderr heartbeat. It shows up to three active reads individually, or the longest waiting read and the number of others. Page and record deltas are measured since that read was last displayed, before local filtering. No continuation URLs or payloads are printed.

Subscription monitoring uses separate Activity Log requests with one provider or resource selector each over the same inclusive UTC interval. Each selector owns its source and any gap. Merge preserves selector and page order, deduplicating nonempty `eventDataId` values per subscription. A failed selector never discards sibling results. Defender assessment queries use `SecurityResources` per subscription with AI inventory. Budget dependencies run after budget discovery. Scheduled actions, alert rules and budgets still need every page for inventory counts and classification; there is no first-match shortcut. Graph sign-ins already select the privileged user and time range.

Foundry logging collection preserves ownership boundaries: paged ARM project discovery is merged with Resource Graph before diagnostic-route expansion; account and project diagnostics remain separate; tenant Microsoft Entra settings never broaden subscription scope; and Application Insights connections are collected only through a safe Resource Graph projection that excludes targets and credentials. Executed aggregate workspace queries retain only counts and timestamps with exact resource or `AADTenantId` filters; evidence does not claim a filter ran when no applicable query was issued.

Optional Microsoft Graph collection reuses the active Azure CLI cloud, tenant,
and identity. When privileged user targets exist, the authentication
registration list is paged once with validated same-host next links and an
in-memory target predicate. Non-target rows are not accumulated in the
snapshot; earlier target matches survive later page failures. A failed/partial
report creates one safe tenant-scoped gap, and Azure CLI token acquisition
failure cannot abort already collected Azure evidence.

Directory presentation is resolved independently from MFA/risk flows. The
collector deduplicates object IDs already referenced by readable RBAC/PIM
evidence and uses the exact typed user, group, service-principal, or device
endpoint with a minimum `$select` projection and the existing worker budget.
It never enumerates the directory, crosses the active tenant, or substitutes
an application/client ID for a service-principal object ID. Graph, assignment,
and exact managed-identity ARM evidence feed one deterministic identity index;
an ID-only, denied, skipped, or not-found optional name remains a local display
limitation rather than a scan-wide coverage gap or an `UNKNOWN` access result.

Conditional Access group targeting is a separate, policy-bounded read. For
already targeted privileged users, AIxSec queries transitive group membership
with the typed group cast, retains only IDs referenced by enabled policies, and
keeps partial/denied evidence distinct from privileged-RBAC group expansion.
Inclusion is OR-based, exclusions take precedence, and only uncertainty that
can change the specific user's result blocks an MFA conclusion.

PIM completeness is source-specific. Active assignment schedule gaps,
conflicting end times, or unverified/contradicting origin role-assignment IDs
can make duration unknown; eligibility or policy-read gaps do not erase a
separately matched active schedule's known end. Full ARM origin IDs and bare
GUID names are matched explicitly rather than by substring.

## Architectural decisions

### Standard library plus Azure CLI credentials

This avoids mandatory package installation in Cloud Shell and keeps authentication within the user's existing Azure CLI session.

### Direct HTTPS instead of `az rest`

Direct `urllib` requests expose HTTP status and `Retry-After`, allow strict host validation, and support deterministic paging while tokens remain in memory.

### Snapshot/evaluator separation

Collectors preserve observed evidence and errors. Evaluators are deterministic and work identically against live snapshots and synthetic fixtures, enabling offline regression coverage.

### Aggregate-only Log Analytics

Queries return counts and last event/arrival timestamps by table/source/category. They never return event bodies, identities from event content, prompts, model output, or saved rule KQL.

### Principal identity resolution

ARM role assignments own the principal object ID and type. Optional exact
Graph reads and managed-identity ARM references can add a display name or
service-principal subtype, but cannot replace that ID/type or change the
assignment finding. Case-insensitive IDs coalesce deterministically; conflicting
types remain explicit rather than selecting whichever row arrived first.

Directory ownership and Azure role assignments are separate. Paged owner
records join on tenant, object kind and ID. Only a verified local application
uses the client ID for its registration lookup. Managed identity attachments
join on exact ARM paths within readable subscriptions. Activity Log evidence
requires a matching grant, principal and in-window successful operation;
neither the owner list nor an operation proves business need. The scope
index uses typed paths so a tenant and its root management group can share
an ID without sharing a display name.

Reports name IDs through one shared resolver in `aixsec/scope.py`, applied
during the same enrichment that rebuilds a saved report. Typed ARM paths take
the names saved at scan time (`metadata.scope_names`) first. A path with no
saved name can take a name from the report's own same-tenant subscription or
inventory row for that exact path, or from a role or policy definition name
recorded beside an assignment or policy trace for that definition. A directory
object ID gets a name only from a same-tenant principal record whose type
family matches the read's (or, when the read records no type, the record's
single family), and only when the read's URL names no different object.
Conflicting names or types, a foreign tenant or an application (client) ID
leave the full ID without a name. The result is additive: `scope_display` on
coverage gaps, source rows and access events, `scope_id_label` on Missing
permissions items and `resolved_scope_names` on the payload. Raw `scope`, IDs,
evidence and counts are unchanged. Both HTML reports show the name beside the
full ID, and `blocked-access.csv` adds `scope_type`, `scope_name` and
`scope_id` columns; an older report without these fields falls back to its
saved names. Sign-in events that record no `tenantId` take the scanned
directory whose sign-in logs were queried (never a user's home or resource
tenant). An older report's `/tenants/current` sign-in marker is resolved the
same way for display and `scope_id` only, while its raw `scope` stays as
saved. A subscription with no verified name is labelled `Subscription <ID>`
once, never `<ID> (<ID>)`.

Service principals keep their Graph display name and object ID; verified
context is a separate `identity_context` list on access reviews, shown as
`principal_display.context` and finding `subject.context`, and exported as
`principal_context` / `subject_context` CSV columns. `ARM_CONFIRMED` context is
the resource that holds a system-assigned identity or the user-assigned identity
resource itself (never the resources it is attached to), from the existing
managed-identity join, or the Azure Policy assignment whose system-assigned
identity has the same tenant and principal ID
(`identity.policy_identity_links`). That assignment must be read at an assessed
subscription or management group compatible with its own scope (a management
group must be in the subscription's recorded ancestry when one is recorded);
mixed identity types, an assignment read with different identities
(`identityConflict`, set at collection without changing policy evaluation), or
one identity on two assignments show nothing. The managed-identity join also
attributes a resource recorded with two different system-assigned principals,
or a user-assigned identity with two principal IDs, to neither. `GRAPH_REPORTED`
context is an in-scope ARM ID from a managed identity's `alternativeNames`,
dropped when ARM records that ID holding another identity, holding no
system-assigned identity, or consuming this identity as a user-assigned one, or
an application's differing `appDisplayName`. Managed-identity context applies
only to a managed-identity candidate and application context only to an
Application service principal, so a known application, user or group never
acquires it from conflicting data; enrichment also drops any context ID that two
principals in the report claim. Only one unambiguous context is shown beside a
name; all remain in the identity evidence. Older reports use their saved
ARM-confirmed managed-identity links.
The collector reuses exact subscription containers and CLI labels only after
subscription confirmation. It resolves the active tenant once, records the
name source or a sanitized lookup state, and does not add optional label
failures to the assessment read manifest. `metadata.directory_names` retains
typed names for recorded Graph objects even when they have no access review.
Owner names require a matching tenant and relationship subject. Enrichment
rebuilds `tenant_display` and name notes from evidence, not previously rendered
labels. `findings.csv`, `blocked-access.csv`, `access-reviews.csv` and
`subscriptions.csv` include name-note fields so an ID fallback is explicit.

Missing permissions and finding guidance share one read classification
(`operator_access.classify_reads`). A read of one directory object links only
findings about that same object in the scan's tenant, with a matching type.
Sign-in and Conditional Access group-membership reads link only the MFA
findings that used them, so a failed sign-in read never links a separate
registration-only finding.

### Offline investigation workspace

The report serializes canonical subscription labels, per-budget and per-principal decision records, control/subscription summaries, a coverage matrix, and CAF Landing Zone evidence alignment. Operators can act without treating passing observations as a score or expanding raw evidence by default.

The browser workspace uses indexed stable IDs for item lookup and review
resolution. Text-search serialization is cached only when a nonempty search is
performed; paging still limits rendered records without limiting filtering,
selection, or export. Navigation actions are bound once per rendered owner so
review updates cannot accumulate handlers.

Every finding owns one serialized presentation contract in `guidance`: checked
sources, concrete result, evidence limit, consequence, owner, inspection
destination, first action, closure evidence, and optional logging context.
Each `subject` carries the typed display label and ID. `decision` contains
ordered `existing`, `missing` and `action` rows derived from that evidence.
Stable `finding_id` values remain the navigation keys; `finding_number` and
`priority_number` label records and groups independently of browser filters.
The CSV export also carries the decision rows and identifiers.
The same contract also owns a stable customer action band and work family.
Saved report payloads are enriched through this single Python mapping before
HTML rendering, so the browser does not maintain a second control-family map.
Lists, Monitoring, Details, Review, JSON, and CSV consume that contract; raw
evidence remains secondary. Logging context includes only retained fields and
never collapses configuration, positive delivery, successful zero rows,
partial/failed reads, skipped queries, or detection coverage into one state.
After subcheck-specific presentation is selected, the evaluator finalizes
`first_action`, `next_steps[0]`, the exported finding `recommendation`, and
closure from the same decision. PASS sequences retain evidence without
prescribing configuration, while UNKNOWN sequences require evidence before
changes. Manual checklists, cost assessments, and authentication-registration
flows retain their dedicated action contracts.
Sentinel route findings additionally serialize one evaluator-owned
`route_outcome` with validated per-category counts, decision, result, limit,
first action, and compact table label. The browser does not independently
reinterpret raw route rows when that contract is present.
`INFO` records a completed, attributable query with no matching activity for
one or more enabled types. It is counted separately from actionable work.
Explicit zeros, partial reads and independent configuration gaps retain
their own decisions.

The same enrichment (`enrich_customer_action_payload`, applied when a report
is serialized, rendered, or rebuilt from a saved `report.json`) derives
`operator_access`, the **Missing permissions** view, with
`assessment.operator_access.build_operator_access`. It reads only the saved
coverage gaps and incomplete source rows, after refreshing the derived
guidance text on scanner coverage-gap access events; the saved evidence is
unchanged, so an older report gains the view without a rescan. Historical
Activity Log and sign-in access events are counted
(`historical_event_count`) but never become items, and only the
`MISSING_PERMISSION` group sets the navigation count.

The review workspace allows multiple independent priority disclosures on
Overview and in filtered Priorities. Back restores the selection, open
groups, focus and position. Both lists render the same finding rows.

The classic Overview starts with a flat customer action plan rather than a scorecard
or a four-item priority preview. It groups exact finding IDs into **Fix now**,
**Gain access or evidence**, **Verify or decide**, **Information only**, **Already configured**, and
**Not applicable** (a scan coverage summary is noted separately, not as a
seventh group), then groups repeated work only when action, owner,
destination, reason, verification, limitation, and follow-up sequence all
match. A compact confirmed-gap index keeps every work family discoverable
before long RBAC/model lists. Scope/result links open the exact underlying
records; raw IDs and technical traces remain behind Details. The proportional
status distribution and resource, principal, denial, privilege, and coverage
sections remain secondary. Screen, keyboard, narrow viewport, and print paths
consume the same report model without recomputing counts or changing
disclosure state.
