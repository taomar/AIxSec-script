# AIxSec control guide

This guide explains every control name emitted by AIxSec, what the scanner actually reads, what a useful result looks like, and what an operator should do next.

AIxSec is an evidence scanner, not a compliance engine. A `PASS` is narrow, a `FAIL` is evidence-specific, and missing access never becomes a pass.

## How to read a finding

Each finding has:

| Field | How to use it |
|---|---|
| **Control** | The exact control name documented in this guide. Filter on it in the HTML Findings view or `findings.csv`. |
| **Title and scope** | The resource, subscription, tenant, workspace, identity, rule, or relationship being assessed. Similar titles at different scopes are independent findings. |
| **Status** | The evidence conclusion: `PASS`, `FAIL`, `REVIEW`, `UNKNOWN`, or `NOT_APPLICABLE`. |
| **Severity** | Investigation priority, not certainty. A high-severity `UNKNOWN` means an important question could not be answered. |
| **Recommendation** | The smallest practical next action. It is advice only; AIxSec does not make the change. |
| **Operator guidance** | Disposition, responsible role, ordered next steps, where to work, evidence for closure, and what to do if the outcome is unmet. These fields are also exported in JSON/CSV. |
| **Evidence** | Labeled `OBSERVED` or `INFERRED`, with source, collection time, and safe machine-readable details. |
| **References** | Documentation relevant to that specific finding. |

### Evidence labels

- **`OBSERVED`** - AIxSec read the cited management API, Resource Graph projection, Graph endpoint, or aggregate workspace query.
- **`INFERRED`** - AIxSec interpreted observed metadata. An inference is not a deployment test, penetration test, or proof of exploitation.

Example:

```text
OBSERVED: publicNetworkAccess is Enabled and the default firewall action is Allow.
INFERRED: the resource has unrestricted public routing configuration.
```

### Status meanings

| Status | Operator meaning |
|---|---|
| `PASS` | The narrow expected condition was observed. Review linked limitations before treating it as effective security. |
| `FAIL` | Readable evidence contradicts the expected condition. Prioritize according to severity and business context. |
| `REVIEW` | Configuration exists, but effectiveness, ownership, baseline, freshness, or business intent requires human confirmation. |
| `UNKNOWN` | Permission, license, API, table, scope, pagination, invalid, unreturned, or partial-query evidence prevented a conclusion. Verify or document visibility before judging posture; do not grant admin roles or remediate configuration merely to clear UNKNOWN. |
| `NOT_APPLICABLE` | Readable evidence establishes that this exact check does not apply. |

Status and severity are independent. `PASS` is not a score, `REVIEW` is not a failure, and `UNKNOWN` is not safe.

### Worked interpretation examples

| Evidence | Correct interpretation |
|---|---|
| The current scanner receives `403` from an inventory API | Current visibility is `UNKNOWN`; this is not evidence that the resource or control is absent. |
| A readable historical Policy or Microsoft Entra event says an operation was blocked | This is observed historical enforcement evidence, not a scanner permission failure and not proof every future path is blocked. |
| Overlapping `Modify` and `Deny` assignments apply | Keep both decisions visible. `Modify` is not equivalent to `Deny`; use the effective decision trace, scope, exemptions, and Policy state. |
| A table has 30 queryable days and 180 total days | Recent 30-day queries are immediately available; older retained data may require search jobs and is not equivalent to Analytics query retention. |
| `ExportFailed` is present with a usable zero sample | Zero failures were observed for that metric window. If the failure metric/sample is absent, failure state is unknown rather than zero. |

## Where to locate and verify evidence

1. In `index.html`, open **Findings**, choose the exact **Control**, then select **Details**.
2. Use **Monitoring & detections**, **Access**, **Budgets**, **Policies / guardrails**, **Blocked / unreadable**, or **Governance & evidence** for the relevant workflow.
3. In `report.json`, filter `findings[]` by the exact `control` value.
4. In `findings.csv`, filter the `control`, `status`, `severity`, `scope`, and `resource_id` columns.
5. Review `coverage.csv` before interpreting an absent finding.
6. Rerun after changing access or configuration and compare the same scope and evidence source.

## Control index

### Scope and evidence

- [`Coverage`](#coverage)

### Identity, RBAC, and secrets

- [`RBAC and PIM`](#rbac-and-pim)
- [`AI data-plane access`](#ai-data-plane-access)
- [`Compromised identities`](#compromised-identities)
- [`MFA and Conditional Access`](#mfa-and-conditional-access)
- [`Keyless authentication`](#keyless-authentication)
- [`AI key access`](#ai-key-access)
- [`Linked Key Vault`](#linked-key-vault)

### Governance, cost, and Defender

- [`AI policy guardrails`](#ai-policy-guardrails)
- [`Cost Management`](#cost-management)
- [`Defender for Cloud`](#defender-for-cloud)

### Resource and model posture

- [`AI network exposure`](#ai-network-exposure)
- [`Encryption`](#encryption)
- [`AI model lifecycle`](#ai-model-lifecycle)
- [`Responsible AI configuration`](#responsible-ai-configuration)
- [`AI gateway ingress`](#ai-gateway-ingress)
- [`AI gateway relationship`](#ai-gateway-relationship)

### Logging and monitoring

- [`Azure Activity Log`](#azure-activity-log)
- [`Security logging`](#security-logging)
- [`Identity logging`](#identity-logging)
- [`Foundry application observability`](#foundry-application-observability)
- [`Security monitoring`](#security-monitoring)
- [`Microsoft Sentinel`](#microsoft-sentinel)
- [`Sentinel ingestion`](#sentinel-ingestion)
- [`Sentinel analytics`](#sentinel-analytics)
- [`Sentinel retention`](#sentinel-retention)
- [`Log Analytics data export`](#log-analytics-data-export)

### Correlation and manual review

- [`Correlated AI risk`](#correlated-ai-risk)
- [`Manual AI security assessment`](#manual-ai-security-assessment)

---

## Scope and evidence

### `Coverage`

- **Purpose:** Prevent incomplete collection from looking like a clean tenant or a passing control.
- **Reads:** Subscription visibility, source manifests, pagination completion, explicit exclusions, permissions, providers, tables, APIs, licenses, and query outcomes.
- **Expected result:** Required sources complete for the intended scope. If no subscription is assessable, the evaluator emits coverage-only results rather than clean RBAC, identity, inventory, or posture conclusions. `UNKNOWN` or a partial scan is expected when a required source is not attempted, denied, skipped, unsupported, malformed, or incomplete.
- **Next steps and limits:** Open **Governance & evidence** or `coverage.csv`; grant only the named read operation or intentionally document the exclusion. An absent resource/finding is meaningful only when the corresponding source is complete.

## Identity, RBAC, and secrets

### `RBAC and PIM`

- **Purpose:** Identify broad or standing privileged management access.
- **Reads:** Role assignments and definitions, inherited scopes, principal type, PIM eligible/active/permanent schedule instances, and readable PIM policy metadata.
- **Expected result:** An observed active assignment remains active evidence even when a separate eligibility exists. Standing/permanent privileged assignments `FAIL`; Owner and User Access Administrator are critical, while other privileged roles are high severity. Eligible-only or active-time-bound access is `REVIEW`; an active assignment with unreadable duration/schedule evidence remains active with unknown duration rather than becoming eligible-only. A complete readable inventory with no privileged assignment produces a summary `PASS`; a collection gap changes that summary to `UNKNOWN`.
- **Next steps and limits:** Confirm owner, purpose, inheritance, approval, activation duration, and review process. Scoped wildcard management actions and applicable exclusions are evaluated consistently across collection, RBAC findings and Access. A failed applicable PIM read prevents a clean privilege summary. Only the exact `Approval_EndUser_Assignment`, `Enablement_EndUser_Assignment`, and `Expiration_EndUser_Assignment` rule IDs with matching rule types contribute activation indicators; MFA uses the documented `MultiFactorAuthentication` value. Missing scope, malformed settings, and invalid ISO 8601 durations remain unverified. Exported `pim_policy_indicators` do not claim assignment-time policy or effective activation when `verified=false`. `access-reviews.csv` keeps active/eligible counts plus observed active assignment, eligibility, active-schedule, duration, role-definition, condition, PIM-policy, and evidence-completeness fields. Role metadata shows potential access, not actual use.

### `AI data-plane access`

- **Purpose:** Surface broad assignments whose role definition declares AI-provider data actions.
- **Reads:** Declared `dataActions` beginning with `Microsoft.CognitiveServices/`, `Microsoft.MachineLearningServices/`, or `Microsoft.Search/`, plus assignment scope and inheritance.
- **Expected result:** A finding is emitted only when at least one of those provider-prefixed actions is assigned at management-group, subscription, or resource-group scope. The result is high-severity `REVIEW`; there is no fleet `PASS`/`FAIL` summary.
- **Next steps and limits:** Validate the actual application capability, project boundary, and human/workload ownership. AIxSec does not invoke data-plane APIs.

### `Compromised identities`

- **Purpose:** Prioritize identities that Microsoft Entra reports as risky; the signal is not proof that an account is compromised.
- **Reads:** Microsoft Graph risky users, sign-in metadata, resolved privileged principals/groups, and readable risk state.
- **Expected result:** A user matches when `riskState` is outside `remediated`, `dismissed`, or `none`, **or** `riskLevel` is medium/high. Each match is `FAIL`: high severity normally and critical when the user is in the privileged-user set. That set includes direct privileged users and retained resolved group members. Complete readable evidence with no match -> `PASS`; empty partial evidence or unreadable Graph -> `UNKNOWN`.
- **Next steps and limits:** Follow the incident process: validate the identity, disable/revoke/rotate only through approved response procedures, and review sign-ins and role assignments. AIxSec gives advice only.

### `MFA and Conditional Access`

- **Purpose:** Distinguish MFA registration from policy enforcement for privileged users.
- **Reads:** Conditional Access policy metadata, privileged sign-ins, applied policy outcomes where readable, and one paged tenant `userRegistrationDetails` report filtered in memory to targeted privileged user IDs. Other tenant records are not retained.
- **Expected result:** A matching enabled policy that requires MFA for the user through direct or resolved group targeting produces `REVIEW`, because exclusions, target resources, directory-role targeting, device/risk conditions, authentication strength and actual enforcement still need verification. A grant that allows MFA **OR** a compliant device is not reported as requiring MFA. A complete readable policy set with no matching MFA requirement produces `FAIL`; unreadable membership/targeting or partial evidence with no match produces `UNKNOWN`. This control never emits `PASS`.
- **Next steps and limits:** Registration is evidence, not enforcement. An invalid, failed, partial, or complete-but-unreturned targeted registration record produces a separate `UNKNOWN` finding without changing the Conditional Access conclusion. Keep the current Azure CLI tenant/session; verify include/exclude logic, authentication strength, device/risk conditions, licensing, report availability, and user state. `UnknownError` does not prove missing privilege or missing registration. AIxSec does not simulate a sign-in or request consent.

### `Keyless authentication`

- **Purpose:** Check whether supported AI resources disable local key authentication.
- **Reads:** Resource properties such as `disableLocalAuth`, identity metadata, and readable resource type.
- **Expected result:** Cognitive Services accounts and AI Search services `PASS` only when `disableLocalAuth=true`, `FAIL` when it is explicitly false, and are `UNKNOWN` when the property is absent/unreadable. This control never emits `REVIEW`; managed-identity metadata is context, not proof of client use.
- **Next steps and limits:** Confirm every client supports Entra authentication before disabling keys. Configuration does not prove clients are using managed identity.

### `AI key access`

- **Purpose:** Keep three different key-risk signals separate.
- **Reads:** Local-auth setting, role permissions that may allow list/regenerate/read operations, and safe management-operation metadata where available.
- **Expected result:** Local auth enabled plus a matching key permission -> critical `FAIL`; local auth enabled without a matched permission -> high `REVIEW`; local auth disabled with a residual key permission -> medium `REVIEW`; local auth disabled with a complete applicable permission inventory and no matched permission -> `PASS`; any incomplete applicable assignment/role-definition inventory or unreported local-auth state -> `UNKNOWN`. Observed key-operation metadata is shown but does not independently change these branches.
- **Next steps and limits:** Remove unused permissions, migrate clients to Entra, and investigate observed operations. AIxSec never calls list-key/regenerate-key APIs or reads credential values.

### `Linked Key Vault`

- **Purpose:** Review Key Vault dependencies linked from ML/AI metadata.
- **Reads:** Exact linked vault resource ID, vault network/RBAC/configuration metadata, relevant assignments, and visibility gaps.
- **Expected result:** AIxSec emits this control only when an AI resource exposes an exact Key Vault resource ID. An unreadable referenced vault is `UNKNOWN`; disabled purge/soft-delete or broadly public access can `FAIL`; other readable linked-vault posture remains `REVIEW`. The control does not emit a fleet-wide `PASS`.
- **Next steps and limits:** If no finding exists, first confirm whether the source exposes a vault ID; absence is not evidence that no vault is used. Confirm the readable link is truly used and review secret/certificate lifecycle separately. Management-plane Owner/Contributor potential to change access is reported separately from current Key Vault data-plane key/secret permissions. AIxSec never reads secret values.

## Governance, cost, and Defender

### `AI policy guardrails`

- **Purpose:** Determine whether readable Azure Policy configuration would restrict important AI creation scenarios.
- **Reads:** Assignments, initiatives/members, exact definitions and versions, parameters, effects/overrides, enforcement mode, scopes, exclusions, selectors, exemptions, and PolicyResources state.
- **Expected result:** A supported effective `Deny` applies to the intended scenario without exemption or scope ambiguity. `Audit`, `Modify`, `DeployIfNotExists`, `DoNotEnforce`, and unsupported expressions remain distinct and usually require `REVIEW`. When Modify and Deny overlap, Modify is evaluated first and can change whether Deny applies; the owner must compare both traces rather than accepting a duplicate fixed outcome.
- **Next steps and limits:** In **Policies / guardrails**, **What does the policy do?** filters scenarios by the plain-language interpretation of raw `decision_state` while JSON/CSV retain the original value. Outcomes distinguish broad/targeted/conditional denies, overlapping Deny/Modify, non-blocking controls, DoNotEnforce, missing optional controls, no deny evidence, unreadable exemptions, and partial evidence. These are inferred future create-time results, not current-resource posture, a tested request, a permission claim, or a historical denial.

### `Cost Management`

- **Purpose:** Check budget, anomaly, notification, and fired-alert evidence without treating a budget as a spending cap.
- **Reads:** Budget amount/currency/period/filter, actual spend when reported, actual/forecast thresholds, recipient emails/roles/action groups, Cost alerts, anomaly scheduled actions, and action-group readability.
- **Outcomes:**

  | Evidence branch | Result |
  |---|---|
  | Budget API unreadable, or partial pagination retains no budget | `UNKNOWN` |
  | Complete readable budget list is empty | high-severity `FAIL` |
  | Retained budget has disabled/expired/recipientless notification configuration | `FAIL` |
  | Retained budget has filters, missing spend/threshold detail, unreadable fired-alert history, or another non-hard reason | `REVIEW`; unreadable fired-alert evidence is an unknown field/reason, not automatically an `UNKNOWN` finding |
  | Current budget has usable thresholds/recipients and no retained reason | `PASS`; delivery is still unverified |
  | Anomaly scheduled-action API unreadable, or partial-empty | `UNKNOWN` |
  | Complete readable anomaly scheduled-action list is empty | `REVIEW` |
  | Enabled daily `InsightAlert` with recipients and a current UTC schedule window | `PASS`; delivery is still unverified and the action says to retain evidence rather than reconfigure |
  | `InsightAlert` schedule is expired/future, disabled, recipientless, or not daily | `FAIL` or `REVIEW` according to the confirmed condition; an ordinary `Email` scheduled action is not counted as anomaly coverage |
- **Next steps and limits:** If a source is absent, open **Blocked / unreadable** before treating configuration as missing. Confirm financial owner, threshold design, currency, scope filters, recipient delivery, forecast handling, and anomaly-license availability. Missing spend is never converted to zero, and a budget is not a spending cap.

Each budget/anomaly assessment carries a scoped `assessment_id`. **Budgets**,
Details, Review, `report.json`, and `budgets.csv` retain that same ID and scope,
including repeated labels such as "No budget observed" in different
subscriptions. Older report rows without an ID receive a deterministic
kind/scope/subject fallback; the display name is never the identity by itself.

### `Defender for Cloud`

- **Purpose:** Review CSPM/AI protection plans and AI-related recommendations.
- **Reads:** Subscription/resource pricing plans, inherited/overridden tiers, assessment resource IDs/status, and AI-related recommendation metadata.
- **Expected result:** Intended CSPM/AI plans enabled with no weaker override and no unresolved unhealthy AI assessment. Free/disabled plans or unhealthy recommendations can `FAIL`; unavailable plan/assessment reads are `UNKNOWN`.
- **Next steps and limits:** Validate licensing, regional/service coverage, recommendation applicability, and remediation ownership. A healthy assessment is not a penetration test.

## Resource and model posture

### `AI network exposure`

- **Purpose:** Identify public routing, permissive firewalls, and incomplete private-link evidence.
- **Reads:** `publicNetworkAccess`, firewall/default action, selected rules, private endpoints/connections, managed-network metadata, and linked network resources.
- **Outcomes:** `publicNetworkAccess=Disabled` -> `PASS`; otherwise a service-aware deny/default firewall with retained IP/network rules -> `REVIEW` as selected-network public access; explicit public access without a restrictive service-aware firewall -> high-severity `FAIL`; missing or contradictory fields -> `UNKNOWN`. Resource Findings and Policy current-posture summaries use the same normalized network facts.
- **Next steps and limits:** Private endpoints, pending connection state, and DNS/routing evidence are reported as context but do not determine this status branch. Verify DNS, routing, firewall path, egress, hybrid connectivity, and actual reachability. A private endpoint alone does not prove isolation.

### `Encryption`

- **Purpose:** Report service-managed/customer-managed encryption metadata without inventing a customer baseline.
- **Reads:** Resource encryption/key-source properties and linked Key Vault identifiers where exposed.
- **Expected result:** Every retained Cognitive Services account, AI Search service, and Azure ML workspace receives a low-severity `REVIEW`. Other inventory families do not receive this finding. AIxSec intentionally emits neither `PASS` nor `FAIL` because no customer CMK baseline is supplied.
- **Next steps and limits:** Confirm regulatory/data classification requirements, key ownership, rotation, availability, and recovery. AIxSec does not read key material.

### `AI model lifecycle`

- **Purpose:** Inventory model deployments, versions, provisioning state, and retirement/ownership questions.
- **Reads:** Foundry/AI Services deployment metadata and linked RAI policy name where readable.
- **Expected result:** Every retained deployment produces `REVIEW`; AIxSec records model/version, provisioning state, and RAI-policy reference but does not calculate age or declare support. A complete empty deployment list is `NOT_APPLICABLE`; an unavailable or partial-empty list is `UNKNOWN`.
- **Next steps and limits:** If deployment evidence is absent, resolve the named read gap before concluding there are no models. Validate catalog support, retirement dates, ownership, and runtime behavior with current service-specific sources and tests. Metadata does not prove model quality or safety.

### `Responsible AI configuration`

- **Purpose:** Surface a specific RAI-policy evidence gap.
- **Reads:** RAI policy collection completeness for a Cognitive Services account.
- **Expected result:** This control is emitted only as high-severity `UNKNOWN` when policy evidence is unavailable or a partial empty result cannot establish absence. Readable deployment/policy details are reported under `AI model lifecycle`, not as a separate pass/fail RAI control.
- **Next steps and limits:** Restore policy metadata read access and rerun, then use approved functional tests for prompt shields/content filters. AIxSec does not submit prompts or validate runtime blocking.

### `AI gateway ingress`

- **Purpose:** Assess the inbound APIM exposure independently from backend privacy.
- **Reads:** APIM tier, `publicNetworkAccess`, classic VNet injection versus v2 integration, approved/pending Gateway private endpoints, and conflicting/missing metadata.
- **Expected result:** A supported private-only posture can `PASS`. Public/external ingress is high-severity `REVIEW`, not `FAIL`, because management metadata does not prove unauthenticated reachability. Conflicting, pending, disabled-without-a-proven-private-path, and internal-mode combinations remain `REVIEW`; unreadable or unsupported core metadata is `UNKNOWN`.
- **Next steps and limits:** Establish a supported private path before disabling public access. A private AI backend does not make APIM ingress private.

### `AI gateway relationship`

- **Purpose:** Decide whether an APIM service has evidence of a direct inventoried AI backend.
- **Reads:** Sanitized APIM API counts and service URL **host only**, then exact unique resource-specific endpoint matching and supporting managed-identity role scopes.
- **Expected result:** Exact direct endpoint or managed-identity-scope evidence produces `REVIEW`, not `PASS`, because it proves neither policy effectiveness nor traffic. Complete no-match/shared-host/indirect cases also remain `REVIEW`; unreadable or partial API evidence is `UNKNOWN`. This control emits only `REVIEW` or `UNKNOWN`.
- **Next steps and limits:** Review APIM APIs/backends/policies manually at the named instance. AIxSec never retains raw URLs, query strings, policy bodies, credentials, keys, or request data.

## Logging and monitoring

### `Azure Activity Log`

- **Purpose:** Separate automatic management-plane recording from optional export.
- **Reads:** Assessed subscription identity and the Azure Activity Log service contract.
- **Expected result:** Automatic recording is a narrow `PASS` for an assessed subscription. This does **not** mean Administrative events are exported, centrally retained, or alerted.
- **Next steps and limits:** Use the separate `Security logging` Activity Log export finding to verify `Administrative` is enabled on the same setting as an approved destination.

### `Security logging`

- **Purpose:** Assess resource, project, and subscription diagnostic configuration at the correct scope.
- **Reads:** Per-scope required categories, categories actually advertised by Azure, enabled direct categories and category groups, destinations on the same setting, confirmed missing categories, unresolved evidence, metrics, and partial/malformed states.
- **Outcomes:** Complete evidence with all advertised required categories routed -> `PASS`. Confirmed missing advertised required routing -> `FAIL`. A required category not advertised -> `UNKNOWN`. Unreadable, partial, or malformed settings/category evidence -> `UNKNOWN` with required items listed as unresolved, not confirmed missing. Missing recommended categories or enabled-but-unrouted categories -> `REVIEW`. Subscription export passes only when `Administrative`, or an advertised group containing it, is routed.
- **Next steps and limits:** If categories/settings are absent, resolve the named source gap before configuring anything. Configure each scope separately; account settings do not inherit to projects. `AzureOpenAIRequestUsage` and `AllMetrics` are operational context, `Trace` is optional, and metrics-only, unsupported, and alternate-sink cases remain distinct. `RequestResponse` is metadata; AIxSec does not collect payload content.

### `Identity logging`

- **Purpose:** Cover the tenant authentication plane independently from Microsoft Graph.
- **Reads:** Tenant `microsoft.aadiam` diagnostic settings/categories; Audit, interactive, non-interactive, service-principal, and managed-identity categories; exact destinations; source-filtered aggregates by `AADTenantId`.
- **Expected result:** Every supported required category routes to an approved destination. Missing enabled categories can `FAIL`; an empty/invalid/denied/partial category inventory, malformed/out-of-scope route, unreadable table inventory, or partial query is `UNKNOWN`. AIxSec evaluates every configured Log Analytics destination independently: one workspace with rows cannot mask another quiet destination. Exact positive rows for the category, table, workspace, and `AADTenantId` are `VERIFIED`; quiet or non-Analytics tables remain `REVIEW`. Alternate sinks are configuration evidence, not delivery proof.
- **Next steps and limits:** When a source is absent, use the per-destination status to distinguish not configured, alternate sink, out of scope, table unavailable, unqueryable plan, query gap, and quiet workload. Relevant Foundry Audit and Entra routes may be split when documented; Sentinel supports cross-workspace queries. Tenant routes never broaden explicit subscription scope, and Graph sign-in/API evidence remains separate.

### `Foundry application observability`

- **Purpose:** Review account connection configuration and project tracing evidence without collecting sensitive application telemetry.
- **Reads:** Safe Resource Graph projection of AppInsights category, `isSharedToAll`, and `metadata.ResourceId`; exact component/workspace metadata; App table plan/retention/protection; exact-component aggregate counts/timestamps.
- **Outcomes:** The account finding is configuration-only: one unambiguous readable component/workspace target -> `PASS`; no account link or duplicate/unresolved same-scope records -> `REVIEW`; partial collection or an unreadable target -> `UNKNOWN`. It does not claim project ingestion. A project can narrowly `PASS` only with one unambiguous direct connection, readable in-scope component/workspace, at least one eligible Analytics-plan App table, and a positive exact-component aggregate row. Account-shared links, same-scope unresolved/duplicate/conflicting links, split workspaces, quiet queries, or no eligible Analytics table -> `REVIEW`. Denied, malformed, out-of-scope, unreadable, or partial metadata/query evidence -> `UNKNOWN`. Rows from another component/workspace or from a table absent from the complete eligible inventory receive no credit.
- **Next steps and limits:** If evidence is absent, start with the exported connection/component/workspace/query state instead of assuming tracing is disabled. Confirm actual project/agent trace use and SDK content-capture settings manually. Sentinel supports cross-workspace queries, so a split workspace is not failure. `AppGenAIContent` metadata or a `Protected` flag does not prove all content is protected: legacy, copied, or temporary opt-out data can remain in other tables. AIxSec never queries `AppGenAIContent`, prompt/response fields, messages, custom dimensions, connection strings, targets, or credentials.

### `Security monitoring`

- **Purpose:** Provide configuration hints for three management-plane patterns and surface matching recent change events.
- **Reads:** String-level Activity Log alert and scheduled-query rule metadata for (1) role-assignment changes, (2) policy-assignment changes, and (3) AI resource/deployment creation; plus a safe projection of matching Activity Log events.
- **Expected result:** The subscription configuration aggregate is medium `REVIEW` when one or more string hints match, high `FAIL` when complete readable configuration has no hint, and high `UNKNOWN` when partial evidence has no retained match. Retained matching Activity Log events are combined into one medium `REVIEW` finding per subscription, not one finding or a higher severity per privileged event.
- **Next steps and limits:** Inspect whether rules are enabled, validate actual KQL, action-group ownership/delivery, suppression, risky-sign-in coverage, and consumption detections manually. The three string hints do not prove enabled-rule effectiveness, sign-in detection, cost anomaly coverage, or successful alert delivery.

### `Microsoft Sentinel`

- **Purpose:** Establish whether each assessed workspace is onboarded and whether connector/health configuration is readable.
- **Reads:** Workspace metadata, onboarding states, data connectors, SentinelHealth aggregates, route count, and partial evidence.
- **Outcomes:** Onboarding unreadable/partial -> `UNKNOWN`; complete no onboarding with diagnostic routes -> `REVIEW`; complete no onboarding and no routes -> `NOT_APPLICABLE`. For an onboarded workspace, connector inventory unreadable, partial connector/health evidence, or unreadable health -> `UNKNOWN`; any exactly attributed connector-health failure -> `FAIL`; `PASS` requires the exact normalized connector resource ID, a documented `Data fetch status change` success, every required configured input, and complete connector/health reads. `Data fetch failure summary` remains failure evidence. Name-only rows, undocumented operations, informational aggregates, rows without success evidence, or zero required configured inputs cannot establish success; readable configuration without exact success or with incomplete inputs -> `REVIEW`.
- **Next steps and limits:** If onboarding/connectors/health are absent, first distinguish a complete empty result from an unreadable or partial source. Document another authoritative SIEM when Sentinel is intentionally not used. Workspace logging checks still run independently of Sentinel onboarding.

### `Sentinel ingestion`

- **Purpose:** Verify that a configured diagnostic route has recent aggregate evidence for the exact source/category.
- **Reads:** Exact route setting, destination decision, source-filtered aggregate counts/timestamps, event/arrival freshness, per-event lag, table plan, and query completeness.
- **Expected result:** A unique direct source/category match can `PASS`. Grouped routes, multiple routes for the same source, or otherwise ambiguous category attribution remain `REVIEW` even when an aggregate row matches. No recent row is `REVIEW` because the workload may be quiet; wrong-source shared data receives no credit; partial/unreadable/unqueried routes are `UNKNOWN`.
- **Next steps and limits:** Generate a safe expected management event or wait for normal traffic, then rerun. Payloads are never collected and no freshness threshold is invented.

### `Sentinel analytics`

- **Purpose:** Review analytics-rule enablement, schedule integrity, incident creation, source data, and execution health.
- **Reads:** Safe rule metadata without saved KQL, SentinelHealth aggregates, relevant workspace ingestion, frequency/lookback/suppression, and collection completeness.
- **Expected result:** A rule can `PASS` when enabled, backed by health attributed to that exact normalized workspace/rule resource ID, fed by recent ingestion attributed to every required configured source, and free of schedule-integrity warnings. Scheduled rules accept only `Scheduled analytics rule run`; NRT rules accept only `NRT analytics rule run`. Similar names, absent/unrelated IDs, undocumented operations, and unrelated workspace activity are not credited. Disabled rules, attributed health failures, or a scheduled query period shorter than its frequency -> `FAIL`. Missing attributed health/data, incomplete required inputs, incident creation disabled, or a retained schedule buffer warning -> `REVIEW`; unreadable/partial rule, ingestion, or health evidence -> `UNKNOWN` unless an independent failure is already proven. NRT and other rule kinds do not use scheduled-rule period/frequency checks. A complete empty rule list is `REVIEW`; a partial empty list is `UNKNOWN`.
- **Next steps and limits:** If the source is absent, inspect the named rule/health/ingestion gap before creating a rule. Inspect saved KQL, entity mapping, suppression, and incident grouping manually. A healthy execution does not prove useful detection logic.

### `Sentinel retention`

- **Purpose:** Show whether relevant tables retain enough directly queryable and total evidence.
- **Reads:** Workspace default, table plan, `retentionInDays`, `totalRetentionInDays`, default/inheritance flags, archive days, alert lookback, and partial/conflicting metadata.
- **Expected result:** `PASS` requires complete recognized table metadata, no conflicts, scan/alert lookback within queryable retention, and the advisory 90-day total-retention comparison met. A known shortfall is `REVIEW`; unreadable/partial tables, unrecognized plans, missing effective values, conflicting default flags, or no relevant retained table is `UNKNOWN`.
- **Next steps and limits:** If a table/source is absent, resolve collection coverage before changing retention. Set retention from investigation, regulatory, cost, and minimization policy. CIS 8.10's 90 days is advisory and MCSB LT-6 remains risk-based. Long-term/search-job data is not the same as immediately queryable Analytics data; AIxSec does not issue billed Basic/Auxiliary `/search`.

### `Log Analytics data export`

- **Purpose:** Separate downstream workspace export from direct resource diagnostic destinations.
- **Reads:** Export-rule enabled state, tables, exact destination metadata, and rule-specific `RecordsExported`, `BytesExported`, and `ExportFailed` metrics.
- **Expected result:** Policy-required rules are enabled for supported tables and all three usable metrics are readable. Positive export with zero failures can narrowly `PASS`; real failure attempts `FAIL`; missing/error samples are not zero and remain `UNKNOWN`/`REVIEW`.
- **Next steps and limits:** Configuration/aggregate metrics cannot prove source-specific delivery, downstream retention, immutability, or permanent loss. No universal export requirement is assumed.

## Correlation and manual review

### `Correlated AI risk`

- **Purpose:** Raise investigation priority when multiple independently confirmed weaknesses converge on one AI resource.
- **Reads:** Existing findings/signals for public exposure, local auth, key permission, Defender, and complete logging configuration.
- **Expected result:** Fewer than two confirmed weakness signals means no correlated finding. Multiple confirmed signals produce `FAIL` with high/critical severity.
- **Next steps and limits:** Treat it as prioritization, not proof of exploitation. Unreadable/partial diagnostics, excluded workspaces, quiet workloads, and valid alternate sinks are unscored context and count at most once.

### `Manual AI security assessment`

- **Purpose:** Give application owners short defensive tasks for important runtime questions that metadata cannot automate.
- **Reads:** No prompt/application payload. The report emits structured checklists for prompt injection, agent/tool permissions, RAG/data leakage/provenance, supply chain, and external/AKS/app-hosted/shadow AI.
- **Expected result:** `REVIEW` is a standard owner checklist, not a detected incident, failed control, or proof that an application exists. HIGH/CRITICAL/MEDIUM describe potential impact if applicable, not confidence.
- **Next steps and limits:** First decide whether the checklist applies and document `NOT_APPLICABLE` when it does not. When it applies, follow the report's ordered owner task, use existing approved assurance/test evidence, record closure evidence, and escalate only confirmed discrepancies. AIxSec does not collect application content or provide adversarial test instructions.

## Supporting report views (not controls)

These views organize evidence but do not create an additional control result:

| View | Purpose |
|---|---|
| **Overview** | Flat security briefing: one proportional five-state finding distribution (not a score), compact scope/access/visibility links, a full-width critical/high action list, then resource, privilege, and coverage evidence separated by light rules rather than dashboard cards. |
| **Resources** | Exact resource inventory, families, direct findings, and wider/unlinked findings. |
| **Policies / guardrails** | Effective Policy decision traces. |
| **Blocked / unreadable** | Scanner coverage gaps, historical Activity Log operations, and historical sign-in denials with separate filterable origins. `FORBIDDEN_AMBIGUOUS` alone does not identify which origin produced the record. |
| **Monitoring & detections** | Prioritized alert/rule/health/activity findings first, then direct destinations, source routes, workspace aggregates, retention/export, Entra, and Foundry App Insights evidence. Configuration hints and retained activity are not automatically incidents or proof of detection effectiveness. |
| **Access** | Principal-centric role/PIM aggregation. |
| **Budgets** | Budget/notification/anomaly evidence keyed by scoped assessment identity. |
| **Governance & evidence** | Coverage matrix, source manifest, references, and landing-zone evidence alignment. Each area exports `area_id`, classification, included/excluded/unmapped controls, exact finding IDs, distinct counts, status counts, and interpretation from the same findings. |
| **Review list** | Operator-selected findings/resources/policies/access events/budget assessments for local export. Counts update from one shared selection set. |

Overview total/status/resource/principal/denial/coverage counts are
keyboard-accessible drill-down links. The total and status paths clear
incompatible finding filters before opening the exact records counted; the
destination shows an Overview drill-down banner and retains existing
Review-list selections. Historical
explicit denials and explicit scanner-read denials are separate counts.
`REVIEW` is not a confirmed incident, historical denials are recorded
activity, and scanner-read denials identify missing visibility rather than a
failed control.

Browser downloads report **Download requested** because the offline page cannot
prove that the browser persisted a file. Clipboard failure opens a labeled
manual-copy surface instead of claiming success. Printing is deliberately
current-view/current-page only and includes a visible scope statement; use the
JSON/CSV/ZIP outputs for complete machine-readable evidence.

The landing-zone/CAF mapping in **Governance & evidence** is a navigation aid that groups AIxSec evidence under familiar operating areas. It is not a scored control, proof of Cloud Adoption Framework conformance, or an organization-approved architecture baseline.

## Common verification chains

### Foundry logging

```text
automatic Activity Log recording
  -> separate subscription Administrative export
  -> account Audit + supported RequestResponse destination
  -> each project Audit destination
  -> tenant Entra audit/sign-in destination
  -> exact source/AADTenantId aggregate evidence
  -> safe App Insights component/workspace metadata
  -> exact component aggregate evidence
  -> manual content/privacy/correlation review
```

### Effective policy

```text
assignment + definition/member + parameters
  -> effect/enforcement/scope/selectors
  -> exclusions/exemptions/version
  -> existing PolicyResources state
  -> conservative future create-time conclusion
```

### Key posture

```text
local auth setting
  + role may permit key operation
  + observed key-operation metadata
```

None of these three key signals automatically proves the others.

## Automation boundary

AIxSec automates management-plane metadata and content-free aggregate telemetry checks. It does not penetration-test prompts, agents, tools, RAG, model behavior, content filters, applications, or exfiltration paths.

Use the [permission matrix](permissions.md) for read requirements and [implementation references](references.md) for source contracts.
