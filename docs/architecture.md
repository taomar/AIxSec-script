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
10. A healthy Sentinel rule does not imply useful detection if relevant source data is absent.
11. Saved Sentinel KQL is excluded; only aggregate built-in queries run.
12. Linked resources are associations, not proof of exclusive ownership or use.
13. Authentication registration is collected once per tenant report, but only targeted privileged-user fields are retained; registration never substitutes for Conditional Access enforcement.
14. Scanner coverage gaps, historical Activity Log operations, and historical sign-in denials retain distinct origins even when their safe classification is the same.
15. Every budget or anomaly assessment has a scoped `assessment_id`. Cards, Details, Review selections, JSON, and `budgets.csv` use that same identity; legacy rows receive a deterministic kind/scope/subject fallback rather than a display-name key.
16. Review state has one authoritative set. Individual and bulk changes update every visible count without rebinding persistent navigation actions or replacing the focused checkbox.
17. The offline report prints only the current rendered view/page and labels that boundary. Hidden or never-rendered views are not presented as complete print evidence.
18. Landing-zone evidence alignment owns an explicit area ID, mapping/exclusion metadata, exact distinct finding IDs, status counts, and interpretation. HTML, JSON, and CSV consume that authoritative roll-up rather than recounting it differently.

## Failure and partial-result behavior

Each source records method, sanitized URL, scope, time, item/page count, and completeness. HTTP errors become coverage gaps. Pagination loops, Resource Graph truncation without a skip token, inaccessible central workspaces, absent `SentinelHealth`, and Log Analytics query failures mark the scan partial.

The report remains useful when some collectors fail, but absent findings must not be interpreted as safe until every relevant gap is reviewed.

Successful earlier pages are retained when a later page is denied, throttled, malformed, repeated, or unsafe. The source and coverage manifests mark the collection partial; first-page failures remain distinct errors.

Each paged endpoint validates its required collection field and row shape.
Missing `value`/`data`, invalid rows, or malformed later pages are not treated
as successful empty reads. Valid earlier rows remain available with an
incomplete reason when the endpoint contract allows partial retention.

Explicit subscription selection is enforced inside the collector. It skips tenant-wide management-group reads, then automatically includes each readable, enabled, same-active-tenant destination subscription reached through an enabled diagnostic-log workspace route. Expansion runs to a normalized fixed point, handles cycles, and never includes unrelated, foreign-tenant, disabled, malformed, or unverified destinations. Default discovery compares Azure CLI and ARM visibility; no visible subscriptions produces a coverage-only report rather than a false empty-tenant success.

Independent live reads use one bounded worker budget (16 by default, configurable with `--workers`; `1` is serial). PIM scope reads, missing role definitions, Azure Policy assignment/exemption reads, policy definitions, and shared initiative members use that same budget in dependency-ordered phases; they do not create nested pools. Resource Graph remains grouped, each `nextLink`/skip-token chain remains serial, and no dataset is truncated to enable concurrency. Token refresh and progress output are single-writer/thread-safe. Results are merged in input order and source/gap manifests are normalized before reporting. Per-request timeouts, retries, and `Retry-After` behavior remain owned by the transport. One nested phase/batch progress state is active at a time: batches temporarily suspend and then resume their parent phase, preventing overlapping heartbeat writers or stale labels. Progress on stderr includes elapsed time, worker use, real completion/error counts, and periodic liveness checkpoints for slow phases without an invented ETA.

Foundry logging collection preserves ownership boundaries: paged ARM project discovery is merged with Resource Graph before diagnostic-route expansion; account and project diagnostics remain separate; tenant Microsoft Entra settings never broaden subscription scope; and Application Insights connections are collected only through a safe Resource Graph projection that excludes targets and credentials. Aggregate workspace queries retain only counts and timestamps with exact resource or `AADTenantId` filters.

Optional Microsoft Graph collection reuses the active Azure CLI cloud, tenant,
and identity. When privileged user targets exist, the authentication
registration list is paged once with validated same-host next links and an
in-memory target predicate. Non-target rows are not accumulated in the
snapshot; earlier target matches survive later page failures. A failed/partial
report creates one safe tenant-scoped gap, and Azure CLI token acquisition
failure cannot abort already collected Azure evidence.

## Architectural decisions

### Standard library plus Azure CLI credentials

This avoids mandatory package installation in Cloud Shell and keeps authentication within the user's existing Azure CLI session.

### Direct HTTPS instead of `az rest`

Direct `urllib` requests expose HTTP status and `Retry-After`, allow strict host validation, and support deterministic paging while tokens remain in memory.

### Snapshot/evaluator separation

Collectors preserve observed evidence and errors. Evaluators are deterministic and work identically against live snapshots and synthetic fixtures, enabling offline regression coverage.

### Aggregate-only Log Analytics

Queries return counts and last event/arrival timestamps by table/source/category. They never return event bodies, identities from event content, prompts, model output, or saved rule KQL.

### Offline investigation workspace

The report serializes canonical subscription labels, per-budget and per-principal decision records, control/subscription summaries, a coverage matrix, and CAF Landing Zone evidence alignment. Operators can act without treating passing observations as a score or expanding raw evidence by default.

The browser workspace uses indexed stable IDs for item lookup and review
resolution. Text-search serialization is cached only when a nonempty search is
performed; paging still limits rendered records without limiting filtering,
selection, or export. Navigation actions are bound once per rendered owner so
review updates cannot accumulate handlers.

The Overview is a flat security briefing rather than a scorecard or card
dashboard. It visualizes the five mutually exclusive finding states as one
proportional distribution, keeps the critical/high owner action list full
width, and presents resource, principal, denial, privilege, and coverage
evidence as separate exact-unit links and sections. Screen, keyboard, narrow
viewport, and print paths consume the same report model without recomputing
counts or changing disclosure state.
