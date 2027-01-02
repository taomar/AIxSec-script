# AIxSec control guide

This guide explains every control name emitted by AIxSec, what the scanner actually reads, what a useful result looks like, and what an operator should do next.

AIxSec is an evidence scanner, not a compliance engine. A `PASS` is narrow, a `FAIL` is evidence-specific, and missing access never becomes a pass. Control headings include derived findings and manual reviews, not just automated reads. When inventory is incomplete, coverage identifies which dependent checks could not run for undiscovered scopes. Observed resources still receive their applicable checks.

## How to read a finding

Each finding has:

| Field | How to use it |
|---|---|
| **Control** | The exact control name documented in this guide. Filter on it in the HTML Findings view or `findings.csv`. |
| **Title and scope** | The resource, subscription, tenant, workspace, identity, rule, or relationship being assessed. Similar titles at different scopes are independent findings. |
| **Status** | The evidence conclusion: `PASS`, `FAIL`, `REVIEW`, `INFO`, `UNKNOWN`, or `NOT_APPLICABLE`. |
| **Severity** | Investigation priority, not certainty. A high-severity `UNKNOWN` means an important question could not be answered. |
| **Recommendation** | The smallest practical next action. It is advice only; AIxSec does not make the change. |
| **Operator guidance** | A common status-aware brief: affected scope, what was checked, concrete result, what was not checked and why, consequence, suggested owner, precise place/field to inspect, first useful action, full action sequence, closure evidence, and what to do if unmet. These fields are also exported in JSON/CSV. |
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
| `INFO` | A completed, readable log query found no matching records for at least one enabled type. This is not a configuration gap: the feature might not have been used. The next step names each such type: no setting change is needed; check that type for the source, destination, and period only if relevant activity was expected. |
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

1. In `index.html`, open **Findings**, filter by **Check**, then select **Finding N** for its evidence. Expand **Priority N** to compare the related records.
2. Use **Log paths** for routes and delivery, **Cost** for budgets and anomaly notification rules, and **Missing permissions** for this scan's reads that didn't complete. In **Classic report** (`classic.html`), use **Monitoring & detections**, **Access**, **Budgets**, **Policies / guardrails**, **Blocked / unreadable**, or **Governance & evidence** for the relevant workflow.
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
- [`Hosted AI application`](#hosted-ai-application)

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
- **Next steps and limits:** In `index.html`, open **Scope and coverage** > **Coverage gaps** and **Missing permissions**; in `classic.html`, **Governance & evidence**; or use `coverage.csv`. Follow each gap's classified cause. Scanner request defects, provider-management failures, intentionally excluded linked destinations, unresolved linked-destination decisions, Graph token/consent failures, throttling, and generic bad requests do not imply an Azure RBAC change. A destination that was not included is called excluded only when retained evidence establishes an intentional scope decision. Grant only a documented read operation when the provider returned evidence of an applicable authorization denial. An absent resource/finding is meaningful only when the corresponding source is complete.

## Identity, RBAC, and secrets

### `RBAC and PIM`

- **Purpose:** Identify broad or standing privileged management access.
- **Scope:** RBAC and PIM use the same known management groups, subscriptions, resource groups, AI resources, gateways, linked dependencies and included diagnostic workspaces. Known resource IDs supply parent group scopes even if the group list fails. Inherited privileged assignments can identify additional PIM scopes, including Azure root `/`, distinct from a tenant-root management group. Explicit subscription restrictions still apply.
- **Reads:** Role assignments and definitions, inherited scopes, principal object ID/type, PIM eligible/active/permanent schedule instances, readable PIM policy metadata, exact managed-identity resources and attachments, optional typed Graph names and ownership, and attributable Activity Log operations.
- **Attribution:** Azure Owner is a role at the named assignment scope. Group, enterprise application and local registration owners are separate directory relationships, not inferred business contacts. Only successful in-window management operations with matching principal and grant evidence are attributed. An operation does not show that the full role is necessary; no observed use is not evidence that a grant is safe to remove.
- **Expected result:** An observed active assignment remains active evidence even when a separate eligibility exists. Standing/permanent privileged assignments `FAIL`; Owner and User Access Administrator are critical, while other privileged roles are high severity. Eligible-only or active-time-bound access is `REVIEW`; an active assignment with unreadable duration/schedule evidence remains active with unknown duration rather than becoming eligible-only. A complete readable inventory with no privileged assignment produces a summary `PASS`; a collection gap changes that summary to `UNKNOWN`.
- **Next steps and limits:** Confirm owner, purpose, inheritance, approval, activation duration, and review process. Scoped wildcard management actions and applicable exclusions are evaluated consistently across collection, RBAC findings and Access. A failed applicable PIM read prevents a clean privilege summary, but an eligibility or policy-read failure does not erase a separately matched active schedule's known end. Only active-schedule gaps, conflicting durations, missing/unverified origin, or a contradicting origin role-assignment ID make that duration unknown. `originRoleAssignmentId` can match the full ARM role-assignment ID or its GUID name; a different GUID is never credited. Only the exact `Approval_EndUser_Assignment`, `Enablement_EndUser_Assignment`, and `Expiration_EndUser_Assignment` rule IDs with matching rule types contribute activation indicators; MFA uses the documented `MultiFactorAuthentication` value. Missing scope, malformed settings, and invalid ISO 8601 durations remain unverified. Exported `pim_policy_indicators` do not claim assignment-time policy or effective activation when `verified=false`. Access always preserves the actual ARM principal type and full object ID; a trusted assignment/Graph/managed-identity display name is added only when exact typed-ID evidence matches. Missing optional naming evidence does not change the access status. `access-reviews.csv` keeps the identity label/source/lookup state and active/eligible counts plus observed active assignment, eligibility, active-schedule, duration, role-definition, condition, PIM-policy, and evidence-completeness fields. Role metadata shows potential access, not actual use.

### `AI data-plane access`

- **Purpose:** Surface broad assignments whose role definition declares AI-provider data actions.
- **Reads:** Declared `dataActions` beginning with `Microsoft.CognitiveServices/`, `Microsoft.MachineLearningServices/`, or `Microsoft.Search/`, plus assignment scope and inheritance.
- **Expected result:** A finding is emitted only when at least one of those provider-prefixed actions is assigned at management-group, subscription, or resource-group scope. The result is high-severity `REVIEW`; there is no fleet `PASS`/`FAIL` summary.
- **Next steps and limits:** Validate the actual application capability, project boundary, and human/workload ownership. AIxSec does not invoke data-plane APIs.

### `Compromised identities`

- **Purpose:** Prioritize identities that Microsoft Entra reports as risky; the signal is not proof that an account is compromised.
- **Reads:** Microsoft Graph risky users, sign-in metadata, resolved privileged principals/groups, and readable risk state.
- **Expected result:** Only explicit `riskState=atRisk` or `riskState=confirmedCompromised` rows produce `FAIL`: high severity normally and critical when the user is in the privileged-user set. `confirmedSafe`, `remediated`, `dismissed`, and `none` are non-active only when they do not conflict with a medium/high or future/hidden risk level. Missing, unrecognized, `unknownFutureValue`, or conflicting rows remain `UNKNOWN`; they are neither an active compromise signal nor evidence of a clean tenant. That privileged-user set includes direct privileged users and retained resolved group members. Complete readable evidence with only known-safe rows -> `PASS`; partial or unreadable Graph -> `UNKNOWN` while any retained active row remains a valid `FAIL`.
- **Next steps and limits:** Follow the incident process only for explicit active states: validate the identity, disable/revoke/rotate only through approved response procedures, and review sign-ins and role assignments. For unreadable riskyUsers evidence, verify `IdentityRiskyUser.Read.All`, a supported role, and Microsoft Entra ID P2 separately; a tenant admin role does not add a missing token scope. AIxSec gives advice only.

### `MFA and Conditional Access`

- **Purpose:** Distinguish MFA registration from policy enforcement for privileged users.
- **Evidence states:** The policy list, registration report and per-user sign-ins are independent. An unread policy list has `policy_read_state: UNAVAILABLE` and null match lists. A partial list preserves observed matches but cannot establish complete targeting. Only a complete empty list establishes zero policies.
- **Targets:** Current privileged PIM schedules, including eligibility without an active assignment, contribute users and group members. Eligibility alone does not create an active grant. Observed user/sign-in risk conditions and configured grant controls are policy metadata, not proof that a response was enforced.
- **Reads:** Conditional Access policy metadata, privileged sign-ins, applied policy outcomes where readable, exact policy-relevant transitive group IDs for already targeted privileged users, and one paged tenant `userRegistrationDetails` report filtered in memory to targeted privileged user IDs. Other tenant records and unrelated group memberships are not retained.
- **Expected result:** A matching enabled policy that requires MFA for the user through direct or resolved group targeting produces `REVIEW`, because exclusions, target resources, directory-role targeting, device/risk conditions, authentication strength and actual enforcement still need verification. Inclusion is OR-based, while explicit user/group exclusions take precedence. An unresolved include group cannot block an independently proven direct/all-user inclusion; an unresolved exclusion blocks only when it could change an otherwise possible match. A grant that allows MFA **OR** a compliant device is not reported as requiring MFA. A complete readable policy set with no matching MFA requirement produces `FAIL`; only targeting uncertainty that can change this user's result produces `UNKNOWN`. This control never emits `PASS`.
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
- **Expected result:** AIxSec emits this control only when an AI resource exposes an exact Key Vault resource ID. An unreadable referenced vault is `UNKNOWN`; disabled purge/soft-delete or confirmed broadly public access can `FAIL`; other readable linked-vault posture remains `REVIEW`. For a successful exact vault read, omitted `enableRbacAuthorization` is evaluated with its documented `false` default and omitted `publicNetworkAccess` with its documented `Enabled` default. The same omissions in a Resource Graph projection remain unresolved until the exact read succeeds. The control does not emit a fleet-wide `PASS`.
- **Next steps and limits:** If no finding exists, first confirm whether the source exposes a vault ID; absence is not evidence that no vault is used. Confirm the readable link is truly used and review secret/certificate lifecycle separately. Management-plane Owner/Contributor potential to change access is reported separately from current Key Vault data-plane key/secret permissions. AIxSec never reads secret values.

## Governance, cost, and Defender

### `AI policy guardrails`

- **Purpose:** Determine whether readable Azure Policy configuration would restrict important AI creation scenarios.
- **Reads:** Assignments, initiatives/members, exact definitions and versions, parameters, effects/overrides, enforcement mode, scopes, exclusions, selectors, exemptions, and PolicyResources state. Each assessed subscription's assignment list is read unfiltered, so it includes assignments inherited from management groups and those made on its resource groups and resources; management groups and AI resource groups are also read with `atScope()`. Each built-in AI policy AIxSec knows is read by its exact definition ID whether or not it is assigned. Policy enrollments are read only for subscriptions that an Enroll-mode assignment reaches.
- **Expected result:** A supported effective `Deny` applies to the intended scenario without exemption or scope ambiguity. `Audit`, `Modify`, `DeployIfNotExists`, `DoNotEnforce`, and unsupported expressions remain distinct and usually require `REVIEW`. When Modify and Deny overlap, Modify is evaluated first and can change whether Deny applies; the owner must compare both traces rather than accepting a duplicate fixed outcome.
- **Next steps and limits:** In **Policies / guardrails**, **What does the policy do?** filters scenarios by the plain-language interpretation of raw `decision_state` while JSON/CSV retain the original value. Outcomes distinguish broad/targeted/conditional denies, overlapping Deny/Modify, non-blocking controls, DoNotEnforce, missing optional controls, no deny evidence, unreadable exemptions/definitions, and partial evidence. `policyEffect` and `definitionVersion` overrides retain initiative-member targeting and `resourceLocation` scope in evaluation order: a location-scoped Deny/Audit change is `REVIEW`, a malformed or unresolved override is `UNKNOWN`, and neither is promoted to universal Deny or known non-blocking behavior. Unrelated member overrides do not weaken an independently verified member. Management-group and resource-group exemption reads use the documented `atScope()` filter; the subscription exemption list remains unfiltered because that contract includes descendant and ancestor exemptions needed before claiming universal Deny. An unreadable exemption source cannot create a Deny: Audit-only and no-trace decisions retain their narrow nonblocking conclusions, while a Deny claim becomes unresolved only when a hidden applicable exemption could change it. Management-group gaps apply only through retained ancestry, and an unreadable narrower-scope definition cannot establish or invalidate a subscription-wide control. These are inferred future create-time results, not current-resource posture, a tested request, a permission claim, or a historical denial.
- **Policy checks (`index.html` > Policies, and Overview > Policies):** The same evidence is also shown per policy rather than per scenario, in one register that both views read and `policy-checks.csv` exports. Both views list only assigned policies with a confirmed gap, banded by control family (network access and private connectivity; authentication and identity; encryption and customer-managed keys; diagnostic logging and monitoring; threat protection and security monitoring; model deployment and capacity governance; other), with the gap's kind, the resources it impacts and the fix; the CSV keeps every policy checked. Both views offer the same combined filters (gap kind, policy name or exact definition ID, policy type, impact) and collapsible family bands; these only narrow or fold the display and never change a gap, impact or count in the register. An **enforcement** gap is a Disabled assignment, one that restricts nothing, Audit where the definition offers Deny for a preventive control (network access, private link, local authentication, managed identity, model or capacity governance), or DoNotEnforce or missing enrollment where the effect would act or the control is preventive; customer-managed keys and diagnostic logging aren't preventive. A **coverage** gap is an assessed subscription, or a notScope, waiver-exemption or resource-selector area within one, that no assignment reaches after every overlapping assignment is combined; resource selectors are compared for each eligible type and named location, so complementary selectors leave no hole, a selector leaving nothing eligible out isn't one, and one that can't be evaluated leaves the policy unconfirmed. A **compliance** gap is a NonCompliant record. Unsettled reads, rule conditions that may leave resources out, Audit-only definitions, Mitigated exemptions and unassigned alternatives aren't gaps; where a subscription as a whole is unsettled, a resource's own settled result can still show a gap for that resource. Impact is separate: none only when every selected resource is compliant or not selected by the rule (or none exists), named resources when NonCompliant or not covered, and otherwise not fully known. For an initiative member, the fix names the initiative parameter the assignment sets, or a `policyEffect` override for that member when it doesn't take its effect from one. For each policy and each assessed subscription, resource and model deployment it selects, every applicable assignment is combined: the strongest effect that reaches the target decides, and the others stay listed. An exclusion (`notScopes`), active exemption, resource selector (groups match any group, and every selector within one), rule condition or version-specific service coverage can leave a target out, and a child assignment can fill a parent's exclusion for its own scope only. A child assignment whose own exclusion or active, selector-free exemption takes in its whole scope applies nothing: it is listed with that exemption, but it is neither partial coverage nor a fill for another assignment's gap; a narrower or expired exemption leaves the rest of its scope covered. Rule keywords (`allOf`/`AllOf`/`allof`, `notEquals`/`notequals` and the other condition operators) are read without case; field names, values and parameter references stay as written, and a condition that repeats a keyword in different case is left unknown. Following Microsoft's applicability logic, AuditIfNotExists and DeployIfNotExists use the whole `if`; other effects use only type, name and kind conditions and treat every other condition as true, or false when negated, so a `not` around a tag, property or resource-group condition never takes a resource out of scope. A definition that allows only Audit or AuditIfNotExists never reads as enforced, and the model-eligibility Deny with both restrictions off restricts nothing. DoNotEnforce evaluates without enforcing; Enroll enforces only on resources in a current enrollment that matches the assignment instance, member and selectors, and an unread or unsupported enrollment leaves only that assignment unverified. A target the rule can select only under conditions the scan couldn't evaluate is potential, not proven, applicability, unless a Compliant or NonCompliant record for that resource from the assignment and initiative member that decide its effect proves the rule applies; a record from another assignment, whose parameters may differ, doesn't. A policy that reaches all of scope with only potential applicability says where it applies isn't verified and is never counted as configured. The strongest effect is the one the definition names, either a literal `then.effect` or the allowed values of the parameter it references, never a rank alias (Modify, DeployIfNotExists and Append share a rank, as do Audit and AuditIfNotExists); an unreadable effect is shown as not known. A deployment rule's guardrail is model governance only when it tests model fields (`model.name`, `format`, `publisher`, `version`), and capacity when it tests `sku` or capacity fields. **Not assigned** needs a completed unfiltered assignment list for every assessed subscription; otherwise the result is **Not verified** with the missing read. Read completeness is judged per scope: an AI resource inventory batch counts only for its own subscriptions, and a model deployment list counts only for its own account. A list that kept items before a later page failed is partial (its items stay targets), a read refused with 401 or 403 needs access, and a read with no record is unknown; none of these is shown as no resources, no deployments or a resource that is gone. Compliance records attach to exactly one policy only when assignment, definition, initiative member, resource type, assignment scope and inventory agree, and every other record is listed with its reason.
- **Defender for Cloud plan and Microsoft Sentinel policies (threat protection and security monitoring):** These checks are separate from operational [Defender for Cloud](#defender-for-cloud) and [Microsoft Sentinel](#microsoft-sentinel) findings. Neither keywords, a subscription without AI resources, an unassigned policy nor an alternate SIEM establishes a gap.
- **Plan selection:** The six dedicated Microsoft definitions and equivalent custom rules evaluate `Microsoft.Resources/subscriptions` (mode All), require `Microsoft.Security/pricings` at subscription scope with tier Standard, and resolve the exact `AI` or `CloudPosture` plan per assignment and initiative member. The [Microsoft batch definition](https://github.com/Azure/azure-policy/blob/f00a11fea9d0ed9db48f9eed7d1fa04ff7a9810e/built-in-policies/policyDefinitions/Security%20Center/MDC_All_Plans_Batch_DINE.json) (`27ac9ca0-9bc7-4f82-be36-a9023a132e01`, v1.0.0) uses `Microsoft.Security/batchPricings/global`. Only true `enableAi` and `enableCloudPosture` switches select those plans. False leaves the plan unchanged. Each subscription holding AI resources is assessed once per definition; each selected plan keeps its own coverage. A single aggregate compliance result cannot identify an individual failed plan or extension.
- **Workspace binding:** A custom rule must evaluate `Microsoft.OperationalInsights/workspaces` and check its `Microsoft.SecurityInsights/onboardingStates` (`default` or unnamed) or a solution with product `OMSGallery/SecurityInsights` and `workspaceResourceId` equal to `[field('id')]`. Only configured destinations for primary AI services, positively linked gateways and dependencies, or Application Insights count, including across assessed subscriptions. A configuration is not proof of log delivery. Subscription Activity Logs and Entra-only routes do not establish relevance. Missing reads, unresolved relationships and out-of-scope workspaces limit the assessment.
- **Reach and effects:** The subscription itself is not reached or excluded by a resource-group assignment, waiver or exclusion. Tenant root, management group and subscription assignments, member overrides, selectors, exclusions, exemptions and overlapping effects are evaluated per eligible target. Disabled, DoNotEnforce or missing enrollment for an enforcing effect can leave gaps; AuditIfNotExists alone is not one. [DeployIfNotExists](https://learn.microsoft.com/azure/governance/policy/concepts/effect-deploy-if-not-exists) requires the template to target the same Standard plan or workspace. Policy expressions pass into ARM through deployment parameters. Unsupported expressions, nested scope changes and unresolved bindings are not proof of deployment. Check the managed identity and required roles, costs, extensions and data-sharing settings before remediating approved existing targets.
- **Evidence:** Azure Policy Enablement States runs only for assigned checks, independently of Azure Policy States for AI resources. Returned, kept, counted, excluded and unattached records are reconciled separately. Missing or partial results do not prove compliance. Compare the [evaluation time](https://learn.microsoft.com/azure/governance/policy/how-to/get-compliance-data#evaluation-triggers) with the current read: Standard plus NonCompliant does not prove an extension failed. A proven coverage gap can have zero current impact, but unread, conflicting or incomplete evidence cannot establish zero. Impacted subscriptions are separate from resources. `policy-checks.csv` places plan coverage in `subscriptions` and workspace coverage in `resources`, with `actual_state` for both. Saved reports predating these checks stay unverified.

### `Cost Management`

- **Purpose:** Check budget, anomaly, notification, and fired-alert evidence without treating a budget as a spending cap.
- **Reads:** Budget amount/currency/period/filter, actual spend when reported, actual/forecast thresholds, recipient emails/roles/action groups, Cost alerts, anomaly scheduled actions, and action-group readability.
- **Scope:** Cost Management alerts and scheduled actions are read independently of budgets. When no budget was retained, subscription alert metadata cannot establish a budget match or an anomaly. Each distinct valid same-subscription action group referenced by a budget is read directly. An invalid, foreign or unreadable reference does not establish delivery.
- **Outcomes:**

  | Evidence branch | Result |
  |---|---|
  | Budget API unreadable, or partial pagination retains no budget | `UNKNOWN` |
  | Complete readable budget list is empty | high-severity `FAIL` |
  | Retained budget has disabled/expired/recipientless notification configuration | `FAIL`; blank, null, or wrong-shaped recipient values are not recipients |
  | Retained budget has filters, missing spend/threshold detail, unreadable fired-alert history, or another non-hard reason | `REVIEW`; unreadable fired-alert evidence is an unknown field/reason, not automatically an `UNKNOWN` finding |
  | Current budget has usable thresholds/recipients and no retained reason | `PASS`; delivery is still unverified |
  | Public-Azure anomaly scheduled-action API unreadable, partial, filtered, scope-mismatched, or carrying missing/unrecognized kind/status/frequency, malformed recipients, or invalid/reversed dates | `UNKNOWN`; do not create or change a rule from incomplete evidence |
  | Public-Azure exact subscription list is complete, unfiltered, and contains zero items | high-severity `FAIL` |
  | Public-Azure exact subscription list is complete and every retained item is a recognized non-`InsightAlert` kind such as `Email` | high-severity `FAIL`; ordinary email does not provide anomaly-notification coverage |
  | Enabled daily `InsightAlert` with valid intended recipients and a current UTC schedule window | `PASS`; this proves rule configuration only, not anomaly occurrence or notification receipt |
  | `InsightAlert` status is `Disabled` or `Expired`, its active window is future/expired, or its explicit recipient array is empty | `FAIL` when no usable sibling exists; `REVIEW` when another usable daily rule is retained |
  | Non-public Azure cloud | `NOT_APPLICABLE`; use the cloud-specific cost monitoring/anomaly process rather than creating a public-Azure scheduled action |
- **Next steps and limits:** If a source is absent, open **Blocked / unreadable** before treating configuration as missing. For a confirmed public-Azure absence, use **Cost Management > Cost alerts > + Add > Anomaly** and add the intended recipients. Inspect an existing rule under **Cost Management > Cost alerts > Alert rules**. Investigate actual anomalies separately under **Cost Analysis > Smart views > Insights**: the Cost Management Alerts API used for budget alert evidence is not an anomaly-event feed. Budget alert firing never proves notification delivery. Confirm financial owner, threshold design, currency, scope filters, recipient delivery, forecast handling, and anomaly availability. Missing spend is never converted to zero, and a budget is not a spending cap.

Each budget/anomaly assessment carries a scoped `assessment_id`. **Budgets**,
Details, Review, `report.json`, and `budgets.csv` retain that same ID and scope,
including repeated labels such as "No budget observed" in different
subscriptions. Older report rows without an ID receive a deterministic
kind/scope/subject fallback; the display name is never the identity by itself.

### `Defender for Cloud`

- **Purpose:** Review CSPM/AI protection plans and AI-related recommendations.
- **Scope:** Pricing requests filter on the two plan names. For subscriptions with AI inventory, Azure Resource Graph filters `SecurityResources` assessments to Cognitive Services account, Azure ML workspace and Search service paths. Only an exact inventoried target is credited. A completed query covers readable rows, not every resource in the subscription; an empty match is not proof of health.
- **Reads:** Exact subscription-scoped `CloudPosture` and `AI` pricing identities, pricing tier, provider-reported `resourcesCoverageStatus`, assessment resource IDs/status, and AI-related recommendation metadata. AI account resource IDs are not supported Defender pricing scopes and are not interpreted as plan overrides.
- **Recovery:** Only after a list or continuation read exhausts retries with HTTP 5xx, read each of the two plans by exact subscription ID and plan name. Keep the original failure in `metadata.defender_pricing_recovery`, validate each response independently and preserve conflicting evidence. Only unresolved reads count as outstanding gaps. Unhealthy assessments link to failed exposure, logging and correlated checks at the same inventory ID, not every finding in the subscription.
- **Expected result:** A subscription with no inventoried AI resource is `NOT_APPLICABLE` only when its AI Resource Inventory source is complete; absent or partial inventory keeps applicability `UNKNOWN`. An unreadable pricing API is reported as unreadable and never converted into `MISSING` plan evidence or a pricing-change recommendation. A complete readable inventory without an exact `CloudPosture`/`AI` row is a distinct missing-row `REVIEW`. An unequivocal exact subscription plan at `Free` remains `FAIL` even on a partial list. Conflicting exact rows or malformed identities remain `UNKNOWN` rather than using first-match order or friendly display text. A narrow plan `PASS` requires exact `CloudPosture` and `AI` rows at `Standard` plus provider-reported `FullyCovered`; this is still configuration evidence, not proof of effective protection. A similarly named/thematic assessment for another resource, missing status, or `NotApplicable` status cannot establish an assessment pass.
- **Next steps and limits:** Validate licensing, regional/service coverage, recommendation applicability, and remediation ownership. `resourcesCoverageStatus` is retained as a distinct provider assertion; AIxSec does not infer actual per-resource protection, alert delivery, or runtime effectiveness from plan metadata. A healthy assessment is not a penetration test.

## Resource and model posture

### `AI network exposure`

- **Purpose:** Identify public routing, permissive firewalls, and incomplete private-link evidence.
- **Reads:** `publicNetworkAccess`, firewall/default action, selected rules, private endpoints/connections, managed-network metadata, and linked network resources.
- **Outcomes:** `publicNetworkAccess=Disabled` -> `PASS`. For AI Services, an exact successful read with public access enabled and no ACL, or an explicit `Allow` default, is high-severity `FAIL`; a `Deny` default is `REVIEW`. For AI Search, a nonempty exact IP allowlist is `REVIEW`, while an exact empty/absent allowlist with public access enabled is `FAIL`. Azure ML selected-IP configuration is evaluated from its ACL-capable exact workspace contract: `Enabled` plus `defaultAction=Deny` remains restricted/`REVIEW`, `Allow` or an exact successful read with no ACL is `FAIL`, and projected public access with unresolved ACL breadth is `REVIEW`. When Resource Graph proves public access is enabled but omits service-firewall breadth and the exact read fails, the known public setting is actionable `REVIEW`, not hidden; malformed, contradictory, or otherwise unreadable configuration remains `UNKNOWN`. Resource Findings and Policy current-posture summaries use the same normalized network facts.
- **Next steps and limits:** Private endpoints, pending connection state, and DNS/routing evidence are reported as context but do not determine this status branch. Verify DNS, routing, firewall path, egress, hybrid connectivity, and actual reachability. A private endpoint alone does not prove isolation.
- **Service endpoint names:** Each finding names the service hostname(s) Azure supplied for that exact resource in `properties.endpoint`, `endpointUrl` or `endpoints` (Foundry/AI Services accounts and AI Search services), reading the exact ARM resource when the Resource Graph row omits them, even when the firewall data is complete. Only resource-specific HTTPS hostnames are kept; path, query, credentials, regional or shared hosts, and any host reported by more than one scanned resource are dropped, and nothing is constructed from resource names, probed, or resolved. When no hostname is shown, the evidence says why: not retained in an older report or inventory row, Azure returned none, the read did not complete, only a regional/shared or invalid value was supplied, or the resource type (Azure ML workspace) publishes no single service hostname. Private endpoint resources that target the resource, from both automatic and manual private-link connections, are listed separately. A hostname identifies the service; it is not evidence of reachability.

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
- **Reads:** RAI policy collection completeness for `OpenAI` and `AIServices` accounts, independently of the deployment read. Other Cognitive Services kinds do not receive a missing-evidence finding for a skipped model or RAI read.
- **Expected result:** This control is emitted only as high-severity `UNKNOWN` when policy evidence is unavailable or a partial empty result cannot establish absence. Readable deployment/policy details are reported under `AI model lifecycle`, not as a separate pass/fail RAI control.
- **Next steps and limits:** Restore policy metadata read access and rerun, then use approved functional tests for prompt shields/content filters. AIxSec does not submit prompts or validate runtime blocking.

### `AI gateway ingress`

- **Purpose:** Assess the inbound APIM exposure independently from backend privacy.
- **Reads:** APIM tier, `publicNetworkAccess`, classic VNet injection versus v2 integration, approved/pending Gateway private endpoints, and conflicting/missing metadata.
- **Expected result:** A supported private-only posture can `PASS`. Public/external ingress is high-severity `REVIEW`, not `FAIL`, because management metadata does not prove unauthenticated reachability. Conflicting, pending, disabled-without-a-proven-private-path, and internal-mode combinations remain `REVIEW`; unreadable or unsupported core metadata is `UNKNOWN`.
- **Next steps and limits:** Establish a supported private path before disabling public access. A private AI backend does not make APIM ingress private.

### `Hosted AI application`

- **Scope:** Hosted App Service sites, Functions, their deployment slots and Container Apps are Azure resources, not Entra app registrations. The scan selects individual IDs, not siblings, names or resource-group neighbors. A direct [Service Connector](https://learn.microsoft.com/azure/service-connector/how-to-integrate-openai) Azure resource target must match an inventoried AI ID. Only the target and authentication type are projected under the exact source app. `Microsoft.ServiceLinker/linkers` is not guaranteed in the [Resource Graph index](https://learn.microsoft.com/azure/governance/resource-graph/reference/supported-tables-resources); a missing row cannot exclude a configured client. No app settings, connection strings, environment values or full linker responses are read.
- **Identity evidence:** An exact managed identity principal (including a user-assigned attachment by full ARM ID) with an assignment declaring relevant data actions at the exact AI resource is **permission context only**. A shared identity, general management role, inherited assignment or eligibility alone does not establish a client. No effective authorization, credential use or runtime inference is claimed. Applications relying only on configuration outside these projections can remain undiscovered.
- **Ingress:** [App access](https://learn.microsoft.com/azure/app-service/overview-access-restrictions) controls the default endpoint, not the private endpoint. Explicit null defaults to enabled without private endpoints or disabled with one; omitted settings or unknown endpoint presence remain unresolved. A load-balanced internal App Service Environment is not public. Review main-site and SCM restrictions separately. [External Container Apps ingress](https://learn.microsoft.com/azure/container-apps/ingress-overview) needs a matching external environment **and** public access enabled for public configuration. Conflicting current and legacy environment IDs cannot confirm this. Internal ingress does not exclude environment-level HTTP routes.
- **Results:** `REVIEW` for retained configuration, `UNKNOWN` for unresolved ingress, never a pass or failure based on topology. Check HTTPS Only for [web apps](https://learn.microsoft.com/azure/well-architected/service-guides/app-service-web-apps#security) and [Functions](https://learn.microsoft.com/azure/azure-functions/security-concepts#require-https); for [Container Apps HTTP ingress](https://learn.microsoft.com/azure/container-apps/ingress-how-to) check `allowInsecure`, not TCP. Omitted is not false. No reachability or cleartext traffic was tested. Missing required projection rows and failed reads remain visible independently of AI inventory.
- **Review path:** Search for the app or slot in **Landscape**, then open its **Hosted AI application** finding. Compare the reported default hostname, target ID and relationship basis before deciding whether to change ingress or authorization. **Hosted AI applications** in coverage describes the visible evidence, not a count of all applications in the tenant.
- **Closure:** Follow the [Well-Architected AI design guidance](https://learn.microsoft.com/azure/well-architected/ai/application-design) and [Foundry chat architecture](https://learn.microsoft.com/azure/architecture/ai-ml/architecture/baseline-microsoft-foundry-chat): validate the client path and caller authorization, verify the actual workload identity, prefer keyless Entra managed identity where supported, scope permissions to the minimum necessary, and confirm audit evidence separately. The reference architecture is not a mandatory topology.

### `AI gateway relationship`

- **Purpose:** Identify configured APIM route candidates to exact inventoried AI resources without claiming effective routing or traffic.
- **Default reads:** Sanitized API counts and API `serviceUrl` **host only**; product/workspace counts; and a best-effort server-side Azure Resource Graph projection limited to backend type, runtime URL, management resource ID, and pool member IDs. Microsoft documents the APIM service resource, but not the backend child type, in the Resource Graph supported-type list; an empty projection is an inventory boundary, not proof of no backend. The APIM backend list REST operation is not called because its documented response can include credential and proxy-secret fields.
- **Hosted backends:** An exact, unique default application host can match a default API URL, a projected backend definition or a static policy candidate. A backend definition alone does not establish a selected route. No hosted reference counts as a direct AI match, even if the app also has a connection or an AI role.
- **Content safety scope:** Of the scopes inspected, Microsoft documents `llm-content-safety` at the service and API levels, not individual operations. Inbound checks apply to requests and outbound checks to responses. An outbound declaration cannot establish a backend route or routing inheritance.
- **Optional reads:** `--include-apim-policy-routing` lists service/API/operation policy collections and distinguishes complete empty from failed, partial and malformed reads. It extracts static literal `set-backend-service` candidates and [policy declarations](https://learn.microsoft.com/azure/api-management/api-management-policies) with scope, section and conditional context. Caller token or certificate validation is distinct from [managed identity to the backend](https://learn.microsoft.com/azure/api-management/api-management-authenticate-authorize-ai-apis), which can also be configured outside XML. Token limits, request/response [content safety](https://learn.microsoft.com/azure/api-management/llm-content-safety-policy) and token metrics are configuration indicators only. They prove neither enforcement nor absence, anonymous access, activity or delivery. Bodies are parsed in memory, DTD/entity declarations and linked content are rejected, and raw XML, expressions, backend names, URLs, paths, credentials, and provider messages are discarded.
- **Expected result:** A direct API default must have an exact same-service API resource ID. A referenced Single backend receives credit only from its unique exact HTTPS runtime target; its management `resourceId` can expose a contradiction but never creates a route match alone. A Pool receives credit only through valid same-service member backend targets; the pool's own URL/resource ID is ignored and reported as unresolved metadata. Identity roles, names, suffixes, sibling-service or malformed IDs, unreferenced/ambiguous backends, and merely existing pools receive none. Exact matched resource IDs, per-source states, configured-candidate counters, and matched-candidate counters are separate facts; every optional field absent from the source stays absent rather than becoming zero, `false`, `NOT_REQUESTED`, or `UNAVAILABLE`. An explicit zero counter never erases an exact matched resource. Primary guidance leads with the configured match or actual named read gap and keeps runtime traffic/effective policy selection explicitly unproven. A complete attempted source with no exact match is `REVIEW`, not an invented read gap. A match is also `REVIEW`, never `PASS`; partial/failed reads without a match are `UNKNOWN`. The optional `--include-apim-policy-routing` path remains available only when policy XML inspection is approved. `route_exclusion_complete` is always false.
- **Next steps and limits:** Review the exact API/product/workspace/operation policy chain in the named service. Conditional routes are reported as candidates without evaluating conditions. Product/workspace policies, fragment contents, dynamic expressions, policy order/effectiveness, and runtime traffic remain disclosed blind spots. Gateway ingress remains a separate control.

## Logging and monitoring

### `Azure Activity Log`

- **Purpose:** Separate automatic management-plane recording from optional export.
- **Reads:** Assessed subscription identity and the Azure Activity Log service contract.
- **Expected result:** Automatic recording is a narrow `PASS` for an assessed subscription. This does **not** mean Administrative events are exported, centrally retained, or alerted.
- **Next steps and limits:** Use the separate `Security logging` Activity Log export finding to verify `Administrative` is enabled on the same setting as an approved destination.

### `Security logging`

- **Purpose:** Assess resource, project, and subscription diagnostic configuration at the correct scope.
- **Closure:** Edit the intended setting or add a named setting when none exists. Select the missing required logs, preserve enabled exports, confirm the intended destination, save and reopen the setting. Verify delivery separately after expected activity. For Search, the portal label is **Logs > Operation logs** (`OperationLogs`); a workspace route uses `AzureDiagnostics`. A setting does not establish destination approval.
- **Reads:** Per-scope required categories, resource categories advertised by Azure, enabled direct categories and category groups, destinations on the same setting, confirmed missing categories, unresolved evidence, metrics, and partial/malformed states. Subscription Activity Log export uses the documented Activity Log category contract and the subscription diagnostic settings themselves; it does not depend on the generic resource category-list endpoint.
- **Outcomes:** Complete evidence with all advertised or documented required categories routed -> `PASS`. Confirmed missing required routing -> `FAIL`. A required resource category not advertised -> `UNKNOWN`. Unreadable, partial, or malformed settings/resource-category evidence -> `UNKNOWN` with retained configuration shown as partial; a coerced zero setting count must not become a complete-empty or missing-category conclusion. Missing recommended categories, enabled-but-unrouted categories, or a category group whose membership is not documented by the retained contract -> `REVIEW`. Subscription export passes only when `Administrative` is explicitly routed or the documented `allLogs` group is routed; AIxSec reports the actual group and destination and does not invent `audit` group membership. Resource types with no required-category baseline report configured direct categories/groups and destination types without claiming required coverage or delivery.
- **Next steps and limits:** If a required source is absent, resolve the named source gap before configuring anything. Configure each scope separately; account settings do not inherit to projects. Activity Log export configuration does not prove delivery, ingestion, retention, or alerting. `AzureOpenAIRequestUsage` and `AllMetrics` are operational context, `Trace` is optional, and metrics-only, unsupported, and alternate-sink cases remain distinct. `RequestResponse` is metadata; AIxSec does not collect payload content.

### `Identity logging`

- **Purpose:** Cover the tenant authentication plane independently from Microsoft Graph.
- **Reads:** Tenant `microsoft.aadiam` diagnostic settings plus the published Audit, interactive, non-interactive, service-principal, and managed-identity category contract; exact destinations; and, only for eligible in-scope Analytics tables, source-filtered aggregates by `AADTenantId`.
- **Expected result:** Every required category routes to an approved destination. A complete empty or disabled settings inventory can `FAIL` routing; unreadable, malformed, or partial settings remain `UNKNOWN`, explicitly state that missing categories were not decided, and retain valid sibling destinations. With no configured Log Analytics route, the dependent ingestion check is `NOT_APPLICABLE`, not `PASS`, a failed query, or a second vague `UNKNOWN`. AIxSec evaluates every configured Log Analytics destination independently: one workspace with rows cannot mask another quiet, failed, unattempted, or ineligible destination. Exact rows are `VERIFIED` only with a finite, nonnegative, integer-valued, non-boolean positive count for the category, table, workspace, and `AADTenantId`. Malformed counts are `UNKNOWN`. Where all configured checks completed and some had no matching records, ingestion is `INFO`; explicit measured zeros and non-Analytics plans are distinct. Alternate sinks are configuration evidence, not delivery proof.
- **Next steps and limits:** When a source is absent, use the per-destination status to distinguish not configured, alternate sink, out of scope, table unavailable, unqueryable plan, query gap, and quiet workload. The aggregate query state is `COMPLETED` only when every applicable unique destination route completes; completed destinations/categories remain visible during `PARTIAL` without making the whole split query complete. Evidence states separately whether an exact-tenant query was planned and actually executed; no route or ineligible table never claims an `AADTenantId` filter ran. Relevant Foundry Audit and Entra routes may be split when documented; Sentinel supports cross-workspace queries. Tenant routes never broaden subscription scope, and Graph sign-in/API evidence remains separate.

### `Foundry application observability`

- **Purpose:** Review account connection configuration and project tracing evidence without collecting sensitive application telemetry.
- **Reads:** Safe Resource Graph projection of AppInsights category, `isSharedToAll`, and `metadata.ResourceId`; exact component/workspace metadata; App table plan/retention/protection; exact-component aggregate counts/timestamps.
- **Outcomes:** The account finding is configuration-only: one unambiguous readable component/workspace target -> `PASS`; no account link or duplicate/unresolved same-scope records -> `REVIEW`; partial collection or an unreadable target -> `UNKNOWN`. It does not claim project ingestion. A project can narrowly `PASS` only with one unambiguous direct connection, readable in-scope component/workspace, at least one eligible Analytics-plan App table, and a positive exact-component aggregate row with a validated integer count. A completed exact check with no matching record is `INFO`. Account-shared links, same-scope unresolved/duplicate/conflicting links, split workspaces, measured zero, or no eligible Analytics table -> `REVIEW`. Denied, malformed, duplicate-table, out-of-scope, unreadable, invalid-count, or partial metadata/query evidence -> `UNKNOWN`. Rows from another component/workspace or from a table absent from the complete eligible inventory receive no credit.
- **Next steps and limits:** If evidence is absent, start with the exported connection/component/workspace/query state instead of assuming tracing is disabled. Confirm actual project/agent trace use and SDK content-capture settings manually. Sentinel supports cross-workspace queries, so a split workspace is not failure. `AppGenAIContent` metadata or a `Protected` flag does not prove all content is protected: legacy, copied, or temporary opt-out data can remain in other tables. AIxSec never queries `AppGenAIContent`, prompt/response fields, messages, custom dimensions, connection strings, targets, or credentials.

### `Security monitoring`

- **Purpose:** Provide configuration hints for three management-plane patterns and surface matching recent change events.
- **Reads:** String-level Activity Log alert and scheduled-query rule metadata for (1) role-assignment changes, (2) policy-assignment changes, and (3) AI resource/deployment creation; plus a safe projection of matching Activity Log events.
- **Consumption:** A separate check reports enabled and disabled Azure Monitor metric rules matching recognized Cognitive Services request, token and utilization metrics. It retains exact in-subscription account scopes where available, not webhook properties or dimensions. Partial or unreadable configuration is `UNKNOWN`; readable configuration is `REVIEW`, including zero matches. This does not measure consumption, detect an incident, prove delivery or rule out other detections.
- **Activity history scope:** `Microsoft.Authorization`, `Microsoft.CognitiveServices`, `Microsoft.MachineLearningServices`, `Microsoft.Search` and exact in-scope `Microsoft.Compute/virtualMachines` IDs referenced by inventoried Azure ML `VirtualMachine` computes. GPU capability, AKS and VM scale sets alone do not qualify. The same restriction applies to historical failures and grant-use observations. No match does not prove non-use or absence of failures elsewhere. Incomplete reads retain observed matches and report a lower bound. This does not change checks of Activity Log diagnostic settings or alert inventory.
- **Expected result:** Only a complete, well-formed empty Activity Log alert list and complete, well-formed empty scheduled-query-rule list produce high `FAIL`. Any nonempty complete configuration is `REVIEW`, whether or not a recognized string hint exists; a hint is context, not proof of coverage. Missing, scoped-partial, or malformed source evidence is `UNKNOWN`, while valid retained sibling entries/hints remain visible. `unrecognized_configuration_count` counts actual retained entries with no recognized hint rather than subtracting category totals. Retained matching Activity Log events are combined into one medium `REVIEW` finding per subscription, not one finding or a higher severity per privileged event. The change-review finding reports the number of retained management operations and never re-labels them as alert inventory, successful detections, or incidents.
- **Next steps and limits:** For nonempty configuration, inspect existing rules, enabled state, conditions/KQL, action-group ownership/delivery, suppression, risky-sign-in coverage, and consumption detections before adding or changing anything. Create rules only after a complete-empty inventory is compared with the approved baseline. The three string hints do not prove enabled-rule effectiveness, sign-in detection, cost anomaly coverage, or successful alert delivery. Activity operations close through approved-change correlation or an owned investigation, not by asserting that detections exist.

### `Microsoft Sentinel`

- **Purpose:** Establish whether each assessed workspace is onboarded and whether connector/health configuration is readable.
- **Reads:** Workspace metadata, onboarding states, data connectors, SentinelHealth aggregates, route count, and partial evidence.
- **Independence:** If onboarding is unreadable, connector and analytics rule reads still run. Observed configuration does not prove onboarding. A complete empty onboarding list skips these Sentinel reads, not independent Log Analytics checks.
- **Outcomes:** Onboarding unreadable/partial -> `UNKNOWN`; complete no onboarding with diagnostic routes -> `REVIEW`; complete no onboarding and no routes -> `NOT_APPLICABLE`. Onboarding, connector inventory, connector health, analytics inventory, and individual rule health remain separate subchecks. A missing connector inventory has an unknown count and cannot borrow successful workspace health; a complete empty inventory is a measured zero but not a healthy connector result. For an onboarded workspace, connector inventory unreadable, malformed health rows, or an absent/failed/partial/unattempted SentinelHealth workspace query -> `UNKNOWN` unless an exact retained failure independently proves `FAIL`. Retained failures take action/closure priority and require disposition plus a later healthy attributed operation. No completed health query ever renders invented zero failures or successful operations. `PASS` requires completed SentinelHealth query provenance, the exact normalized connector resource ID and workspace, the documented `Data fetch status change` operation, reconciled positive success counts, every required configured input, and complete connector/health reads. `Data fetch failure summary` with a positive event count remains failure evidence even though its documented status is `Informational`. Only explicit `Failure` contributes to normal failure counts; `Warning`, `Partial Success`, blank, and other unclassified statuses remain inconclusive. Name-only rows, undocumented operations, historical success rows without completed query provenance, informational/unclassified aggregates, rows without success evidence, or zero required configured inputs cannot establish success.
- **Next steps and limits:** If onboarding/connectors/health are absent, first distinguish a complete empty result from an unreadable or partial source. Document another authoritative SIEM when Sentinel is intentionally not used. Workspace logging checks still run independently of Sentinel onboarding.

### `Sentinel ingestion`

- **Purpose:** Verify that a configured diagnostic route has recent aggregate evidence for the exact source/category.
- **Reads:** Exact route setting, validated destination, source-filtered aggregate counts/timestamps, event/arrival freshness, per-event lag, table plan, source-manifest request state, and query completeness. The Azure Machine Learning supported-log summary currently leaves two table cells blank, while the resource table index and individual schemas publish `AMLManagedNetworkEvent` for `ManagedNetworkEvent` and `AmlComputeClusterNodeEvent` for `AmlComputeClusterNodeEvent`. AIxSec uses the more specific schema evidence: `AMLManagedNetworkEvent` is eligible for normal source-filtered checks because it documents `Category`, `_ResourceId`, and `TimeGenerated`; `AmlComputeClusterNodeEvent` is planned as `SOURCE_ID_NOT_DOCUMENTED` and is not queried because its schema documents no `_ResourceId` or equivalent reliable source key. Direct categories and resolved `allLogs` membership are planned only against the exact resource type. An omitted/null mode on an ML workspace is resource-specific; explicitly reported legacy `AzureDiagnostics` evidence is retained, but a shared destination's mere table presence never changes the source mode. Only configured categories and eligible Analytics-plan tables are queried, including accessible cross-subscription workspace destinations. The evaluator exports one authoritative `route_outcome` containing the decision, per-category counts, shared-table counts, result, evidence limit, first action, and route-table label; findings, Monitoring, Details, JSON, and CSV consume that same outcome. Known table lists use strict Kusto `union` resolution; fuzzy resolution is not used because it can omit inaccessible tables while returning a warning and partial-looking success.
- **Expected result:** Only a positive, finite `EventCount` for the exact source and category can contribute to `PASS`, and multi-category matches retain each category count rather than a cross-category sum. Every credited row must name a compatible `SourceTable` that appears in the recorded submitted table set and belongs to the source resource type. `AzureDiagnostics` requires an explicitly effective legacy mode plus an exact matching category. A blank-category resource-specific row is category-specific only when the source-scoped table maps to exactly one category. For shared AML tables such as `AmlModelsEvent` and `AmlDeploymentEvent`, a blank-category row is retained once as source/table/destination evidence and remains `REVIEW`; it is never counted once for every mapped category. Explicit categories and resolved category-group members are evaluated together; an unresolved group cannot produce `PASS`, and one unmappable category keeps the route incomplete. A table documented without a source identifier is an `UNKNOWN` attribution limit, not a quiet result, missing query, access denial, or invitation to guess from a cluster name. A category/table collision from another resource type or incompatible saved mode is excluded. Disjoint settings at the same source/workspace can verify independently; overlapping categories or unresolved category groups remain `REVIEW`. A valid zero count names only the measured table/category, or the shared table when category attribution is unavailable; other configured categories remain unmeasured.
- **No matching records:** A completed, attributable query of all enabled types with some or all types absent is `INFO` when there is no independent delivery limitation. A grouped query need not return a row for an absent category. This is not a measured zero or a reason to change the setting. The report retains any separate source configuration gap. `matching_rows=null`, malformed/non-integer/boolean counts, malformed setting/destination, partial or failed requests, and expected tables absent from the submitted query set are `UNKNOWN`; none may be described as a successful zero or no-row result. Valid rows for another source remain visible but receive no credit.
- **Next steps and limits:** Retain positive shared-table evidence without changing healthy logging or crediting every mapped category. For a table-level zero, first confirm expected activity. When a table lacks a source identifier, use approved source-specific evidence rather than retrying the same aggregate or guessing from a cluster name. For a mapping/type/mode mismatch, missing table, unsupported plan, or undocumented category, follow the structured reason: do not ask the customer to choose a table, change a plan solely for AIxSec, or treat the limitation as an access denial. Run another exact query only when an eligible table was genuinely not checked. Payloads are never collected and no freshness threshold is invented.

### `Sentinel analytics`

- **Purpose:** Review analytics-rule enablement, schedule integrity, incident creation, source data, and execution health.
- **Reads:** Safe rule metadata without saved KQL, SentinelHealth aggregates, relevant workspace ingestion, frequency/lookback/suppression, and collection completeness.
- **Expected result:** A rule can `PASS` only when `enabled` is the boolean `true`, backed by a completed SentinelHealth workspace query and health attributed to that exact normalized workspace/rule resource ID, fed by recent ingestion from every required table that the alert-rule payload itself explicitly reported and that the completed scoped aggregate query actually included, and free of schedule-integrity warnings. Boolean `false` is disabled; missing or non-boolean enabled state is `UNKNOWN`, never disabled. Independent schedule gaps and attributed health failures remain `FAIL` even when enabled state or input metadata is unknown. `requiredDataConnectors` is a documented alert-rule-template field, so an unmarked template-like field on a rule is context only and cannot establish rule-instance requirements. Every `count()`/`countif()` value used for credit must be finite, nonnegative, integer-valued, and not boolean; health totals must reconcile to `EventCount`. Scheduled rules accept only `Scheduled analytics rule run`; NRT rules accept only `NRT analytics rule run`. Similar names, absent/unrelated IDs, undocumented operations, unrelated workspace activity, numeric strings, booleans, infinities, fractional counts, contradictory totals, historical success rows without completed query provenance, inventory-only table eligibility, fuzzy-union omissions, and required tables outside the recorded queried table set are not credited. Disabled rules, attributed health failures, or a scheduled query period shorter than its frequency -> `FAIL`; exact retained failure evidence is preserved even when the current health query is incomplete. Missing attributed health/data from tables that were actually queried, complete zero inputs, incomplete required inputs, incident creation disabled, or a retained schedule buffer warning -> `REVIEW`; malformed counts, unqueried/unsupported required tables, or unreadable/skipped/failed/partial rule, ingestion, or health evidence -> `UNKNOWN` unless an independent failure is already proven. A complete empty rule inventory is an inventory-level `REVIEW`; partial-empty or unavailable inventory is `UNKNOWN` and never generates a nonexistent rule action. NRT and other rule kinds do not use scheduled-rule period/frequency checks.
- **Next steps and limits:** If the source is absent, inspect the named rule/health/ingestion gap before creating a rule. Inspect saved KQL, entity mapping, suppression, and incident grouping manually. A healthy execution does not prove useful detection logic.

### `Sentinel retention`

- **Purpose:** Show whether relevant tables retain enough directly queryable and total evidence.
- **Reads:** Workspace default, table plan, `retentionInDays`, `totalRetentionInDays`, default/inheritance flags, archive days, alert lookback, and partial/conflicting metadata.
- **Expected result:** `PASS` requires complete recognized table metadata, no conflicts, the exact scanner lookback within queryable retention, every known rule lookback within queryable retention, and the separate advisory 90-day total-retention comparison met. A known shortfall is `REVIEW`; unreadable/partial tables, unrecognized plans, missing effective values, true inherited-value conflicts, or no relevant retained table is `UNKNOWN` and reports no zero-gap counts. If no rule lookback is assessed, the report says so rather than rendering `None` or an invented zero. The documented 90-day no-charge defaults for `AzureActivity` and Application Insights tables are valid inherited effective values even when the workspace default is 30 days.
- **Next steps and limits:** If a table/source is absent, resolve collection coverage before changing retention. Keep scanner lookback, known alert lookback, advisory total retention, and policy-required total/queryable retention as distinct decisions. Set retention from investigation, regulatory, cost, and minimization policy. CIS 8.10's 90 days is advisory and MCSB LT-6 remains risk-based; a known 30-day table is actionable `REVIEW`, not an invented conflict or hard failure. Long-term/search-job data is not the same as immediately queryable Analytics data; AIxSec does not issue billed Basic/Auxiliary `/search`.

### `Log Analytics data export`

- **Purpose:** Separate downstream workspace export from direct resource diagnostic destinations.
- **Reads:** Export-rule enabled state, tables, exact destination metadata, and rule-specific `RecordsExported`, `BytesExported`, and `ExportFailed` metrics.
- **Expected result:** Inventory-level and rule-level outcomes are separate. Unreadable/partial rule inventory -> `UNKNOWN`; complete empty inventory -> applicability `REVIEW`, not a missing-metric rule. For an individual rule, policy-required rules are enabled for supported tables and all three usable nonnegative metrics are readable. Positive export with zero failures can narrowly `PASS`; positive `ExportFailed` is `FAIL` requiring failed-attempt investigation but is not proof of permanent loss. Missing/error/negative/boolean/non-finite samples are invalid rather than zero and remain `UNKNOWN`/`REVIEW`.
- **Next steps and limits:** Disabled rules first require an intent/applicability decision; they do not instruct operators to confirm the rule is enabled. Configuration/aggregate metrics cannot prove source-specific delivery, downstream retention, immutability, or permanent loss. No universal export requirement is assumed.

## Correlation and manual review

### `Correlated AI risk`

- **Purpose:** Raise investigation priority when multiple independently confirmed weaknesses converge on one AI resource.
- **Reads:** Existing findings/signals for public exposure, local auth, key permission, Defender, and complete logging configuration.
- **Expected result:** Fewer than two confirmed weakness signals means no correlated finding. Multiple confirmed signals produce `FAIL` with high/critical severity.
- **Next steps and limits:** Treat it as prioritization, not proof of exploitation. Unreadable/partial diagnostics, excluded workspaces, quiet workloads, valid alternate sinks, unresolved local-auth state, and key permissions whose resource setting is unknown are unscored context and count at most once. Result and action text names only the retained contributing signals; it does not prescribe diagnostics, Defender, network, authentication, or access changes unless that exact signal was established.

### `Manual AI security assessment`

- **Purpose:** Give application owners short defensive tasks for important runtime questions that metadata cannot automate.
- **Reads:** No prompt/application payload. The report emits structured checklists for prompt injection, agent/tool permissions, RAG/data leakage/provenance, supply chain, and external/AKS/app-hosted/shadow AI.
- **Expected result:** `REVIEW` is a standard owner checklist, not a detected incident, failed control, or proof that an application exists. HIGH/CRITICAL/MEDIUM describe potential impact if applicable, not confidence.
- **Next steps and limits:** First decide whether the checklist applies and document `NOT_APPLICABLE` when it does not. When it applies, follow the report's ordered owner task, use existing approved assurance/test evidence, record closure evidence, and escalate only confirmed discrepancies. AIxSec does not collect application content or provide adversarial test instructions.

## Supporting report views (not controls)

These views organize evidence but do not create an additional control result.

The security review workspace (`index.html`) has **Overview** (action map,
its **Policies** tab before **Tenant**, and the resource and identity
pickers), **Priorities**, **Findings**, **Log paths**, **Cost**, **Policies**,
**Evidence** (the last finding opened), **Review areas**,
**Scope and coverage**, and **Missing permissions**, pinned last; the
[README report guide](../README.md#output-files) describes them. The classic
report (`classic.html`, linked as **Classic report**) has these views:

| View | Purpose |
|---|---|
| **Overview** | Flat security briefing: one proportional finding distribution (not a score) across the six customer action bands, plus any **Scan coverage summary**, an `UNKNOWN` roll-up of read and access records that is not another failure or status; compact scope/access/visibility links, a full-width critical/high action list, then resource, privilege, and coverage evidence separated by light rules rather than dashboard cards. |
| **Resources** | Exact resource inventory, families, direct findings, and wider/unlinked findings. |
| **Policies / guardrails** | Effective Policy decision traces. |
| **Blocked / unreadable** | Scanner coverage gaps, historical Activity Log operations, and historical sign-in denials with separate filterable origins. `FORBIDDEN_AMBIGUOUS` alone does not identify which origin produced the record. |
| **Monitoring & detections** | Prioritized alert/rule/health/activity findings first, then direct destinations, source routes, workspace aggregates, retention/export, Entra, and Foundry App Insights evidence. Configuration hints and retained activity are not automatically incidents or proof of detection effectiveness. |
| **Access** | Principal-centric role/PIM aggregation showing the actual type and a trusted display name when available, otherwise the full object ID. Display-name fallback is filterable and does not change the security decision. |
| **Budgets** | Budget/notification/anomaly evidence keyed by scoped assessment identity. |
| **Governance & evidence** | Coverage matrix, source manifest, references, and landing-zone evidence alignment. Each area exports `area_id`, classification, included/excluded/unmapped controls, exact finding IDs, distinct counts, status counts, and interpretation from the same findings. |
| **Review list** | Operator-selected findings/resources/policies/access events/budget assessments for local export. Counts update from one shared selection set. |

Related-finding links require an exact concrete resource, an explicit unique
entity such as one assignment/rule/budget, or the same diagnostic-setting and
destination pair. A shared subscription, resource group, workspace destination
alone, or another broad scope does not establish a relationship.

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
