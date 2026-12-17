# Control and evidence semantics

## Control states

| State | Meaning |
|---|---|
| `PASS` | A narrowly defined configuration/evidence condition was observed. It is not a certification. |
| `FAIL` | Observed evidence contradicts the stated control. |
| `REVIEW` | Configuration exists, a baseline is absent, a quiet workload is possible, or effectiveness needs human verification. |
| `UNKNOWN` | Missing permission, license, API, table, retention, health telemetry, inaccessible workspace, or partial collection prevents a conclusion. |
| `NOT_APPLICABLE` | The readable state makes that specific check inapplicable. |

## Evidence labels

`OBSERVED` means AIxSec read or executed the cited source. `INFERRED` means AIxSec interpreted observed metadata. A finding can contain both.

Examples:

- **OBSERVED:** `publicNetworkAccess` is `Enabled`.
- **INFERRED:** the resource is exposed to public routing because the default firewall action is not deny.
- **OBSERVED:** an identity is registered for MFA.
- **INFERRED:** registration alone cannot prove Conditional Access enforcement.
- **OBSERVED:** a Sentinel analytics rule is enabled and has successful `SentinelHealth` rows.
- **INFERRED:** it may still be ineffective if the expected source is not ingesting.

## Automated versus manual

AIxSec automates management-plane configuration and aggregate telemetry checks. It does not penetration-test prompts, agents, tools, RAG, model behavior, content filters, applications, or data exfiltration paths.

The HTML report contains review checklists for:

- direct and indirect prompt injection;
- excessive agent/tool/data-source permissions and high-impact action approval;
- RAG document authorization, tenant isolation, provenance, stale data, and leakage;
- packages, images, model sources, prompt templates, MCP servers, CI/CD identities, signatures, vulnerabilities, and attestations;
- app-hosted, AKS-hosted, external, and shadow AI discovery.

## Sentinel correlation

AIxSec correlates:

```text
supported diagnostic categories
  -> every enabled-log destination (workspace, storage, Event Hub, partner)
  -> exact workspace ARM ID and requested/linked subscription decision
  -> readable workspace and table plan/query/total retention
  -> source- and category-filtered aggregate ingestion
  -> connector/rule configuration
  -> SentinelHealth aggregate execution evidence
```

Important states:

- explicit scans automatically include accessible, enabled, same-active-tenant destination subscriptions through a fixed-point expansion; unrelated subscriptions remain out of scope;
- malformed, query-bearing, fragment-bearing, foreign-tenant, disabled, or unreadable workspace references are retained as `UNKNOWN`, not followed;
- only enabled log categories/category groups create routes; metrics-only and disabled-log settings do not expand scope;
- resource routes never receive Azure Activity rows, and subscription Activity rows require an exact subscription ID;
- separate settings/categories remain separate route IDs; shared-workspace or different-category traffic is not cross-credited;
- enabled diagnostics + no recent data = `REVIEW`, not automatic failure;
- shared workspace has data but not from the source = no ingestion credit;
- destination workspace is inaccessible = `UNKNOWN`;
- HTTP 200 `PartialError` query results and partial table pages retain disclosed rows but cannot pass affected routes, rules, or retention;
- event freshness, arrival freshness, and per-event ingestion lag are separate values; AIxSec does not invent a freshness threshold;
- AIxSec queries Analytics-plan tables through the normal aggregate endpoint and does not issue billed Basic/Auxiliary `/search` queries;
- rule enabled but no health telemetry = `UNKNOWN` or `REVIEW`, not healthy/broken;
- scheduled query period shorter than frequency = `FAIL`;
- query period lacks a five-minute ingestion buffer = `REVIEW`;
- NRT and non-scheduled rules are not judged by scheduled frequency/lookback checks;
- disabled rule or recorded health failure = `FAIL`.

Correlated AI risk counts one underlying logging weakness once. Unreadable/partial diagnostics, excluded workspaces, quiet workloads, and a valid alternate sink are disclosed as unscored context rather than converted into confirmed weaknesses.

### Retention

For each relevant table, AIxSec reports the plan, API-provided effective values, `retentionInDaysAsDefault` and `totalRetentionInDaysAsDefault`, analytics/query retention, total retention, archive/long-term days, and the evidence source for inheritance. `-1` is interpreted only through the documented inheritance semantics. Missing, invalid, conflicting, or partial values remain `UNKNOWN`.

The report separately asks whether:

- the requested AIxSec lookback is directly queryable;
- the maximum readable Sentinel alert lookback fits inside query retention;
- older data remains retrievable only through long-term/search-job behavior;
- total audit-log retention meets the advisory CIS Safeguard 8.10 90-day benchmark.

The 90-day value is an advisory comparison, not a universal customer or regulatory policy. Microsoft Cloud Security Benchmark LT-6 remains risk-based. Native Azure Activity Log retention, Log Analytics retention, long-term retention, and downstream archive retention are different controls.

### Export

Direct resource/subscription diagnostic destinations and downstream Log Analytics data export rules are reported separately.

For each data export rule, AIxSec reports enabled state, configured tables, destination type/resource, and rule-specific `RecordsExported`, `BytesExported`, and `ExportFailed` metrics when readable. Positive records without a readable failure metric are not a pass. Missing metric samples are not converted to zero, and observed failures are attempts—not proof of permanent loss.

Configuration and aggregate workspace metrics cannot prove that a specific source was delivered, that the destination retained the data, that storage is immutable, or that recovery is possible. No export requirement is assumed when customer policy is absent.

## Key access

The report separates:

1. **Key access allowed by resource setting** (`disableLocalAuth=false`).
2. **Permission may permit key access** (role actions/data actions such as list/regenerate/read).
3. **Observed key operation use** (management operation metadata where available).

None of these automatically proves the others. AIxSec never invokes list-key APIs or reads credential values.

## Effective AI and Foundry policy decisions

The Policies / guardrails view answers narrowly scoped questions such as whether readable configuration would deny a new AIServices, Azure OpenAI, Azure AI Search, or Machine Learning resource with public access.

AIxSec uses exact supported Microsoft built-in IDs/versions or a conservative exact custom-rule shape. It evaluates each independent assignment and initiative member with:

- assignment and observed inheritance path;
- assignment/effective definition version;
- explicit initiative parameter mappings and member constants/defaults;
- effect overrides by exact member reference ID;
- `enforcementMode`, scope, `notScopes`, selectors, and exclusions;
- active/expired exemptions by assignment, scope, and member;
- the difference between unrestricted public access, selected networks, and fully disabled public access;
- `PolicyResources` state for existing resources, joined to the exact assignment, definition/member, and relevant resource type.

Configured Deny is an **INFERRED** create-time decision, not a deployment test or historical denial. `Audit`, `AuditIfNotExists`, `Modify`, `DeployIfNotExists`, `Disabled`, `DoNotEnforce`, unsupported expressions, version conflicts, targeted scopes, and incomplete exemption reads remain distinct. A Modify can run before Deny, so overlapping Modify/Deny configuration does not prove a block. Missing Deny evidence never proves that creation is allowed.

Policy-state history is separate from configuration. An unreadable `PolicyResources` query makes current compliance evidence unavailable but does not erase a separately readable assignment. An unreadable exemption path can change effective enforcement and therefore prevents a universal conclusion.

## Blocked, denied, and unreadable evidence

The Blocked / unreadable view separates:

- scanner read authorization denials from ambiguous 403s, authentication expiry, throttling, transient failures, intentional skips, unsupported APIs, and later-page partial reads;
- structured Azure Activity Log authorization or `RequestDisallowedByPolicy` evidence from generic `Failed`, conflict, validation, throttling, server, and policy-evaluation failures;
- Microsoft Entra error `53003` with enforced Conditional Access failure from report-only or unrelated sign-in failures;
- observed historical events from inferred future Azure Policy effects.

The safe Activity Log projection retains event/correlation IDs, invariant operation/status/substatus, authorization action, time, and resource scope. It excludes raw claims, messages, and properties. Historical counts are always marked incomplete when visibility or retention cannot establish a full event population.

## API Management in the AI line of sight

AIxSec inventories `Microsoft.ApiManagement/service` without expanding into backend resources or policy contents. It retains only public network settings, tier, virtual-network type, approved `Gateway` private-link evidence, sanitized counts, and exact AI resource IDs whose unique resource-specific endpoint host matches an APIM API `serviceUrl` host.

The scanner never retains raw API URLs, API metadata, query strings, backend credentials, proxy settings, policy bodies, keys, or request data. Regional/shared Cognitive endpoints, Azure ML discovery URLs, Foundry project paths, multiple resources sharing one host, indirect routing, pools, and unreadable/partial API lists remain unresolved. Exact APIM managed-identity role scopes on AI resources are supporting evidence only.

Ingress and backend privacy are separate. Internal injection, External injection, outbound-only VNet integration, inbound private endpoints, and `publicNetworkAccess` are reported independently. A private endpoint or private AI backend does not disable public APIM ingress. Public access enabled is configuration evidence, not proof of anonymous reachability. AIxSec recommends establishing a supported private path before disabling public access and treats pending/unverified or conflicting classic-injection/private-endpoint evidence as `REVIEW`/`UNKNOWN`.

## Budgets and cost alerts

AIxSec evaluates each readable budget independently:

- amount and currency, without aggregating unlike currencies;
- current spend and utilization when reported (`missing` is never converted to zero);
- current, future, or expired time period and filters;
- actual versus forecast thresholds, operators, frequency, enabled state, recipient roles/emails/action groups;
- referenced action-group readability, enabled state, and receiver configuration;
- configured budget versus readable crossed/fired alert evidence;
- anomaly `InsightAlert` status, daily schedule, dates, and recipients.

Configuration does not prove delivery, ownership, or a hard spending cap.

## Azure Landing Zone alignment

The report maps existing evidence to Microsoft CAF's eight design areas. Rows distinguish platform/workload, assessed/partial/unassessed scope, automated evidence, and what remains manual. This is not a compliance certification and does not judge custom topology by naming convention.
