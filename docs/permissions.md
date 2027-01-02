# Least-privilege permission matrix

AIxSec accepts partial visibility and reports every inaccessible component. Do not grant broad rights solely to make every check pass.

## Azure management plane

| Evidence | Relevant read operations |
|---|---|
| Resources and dependencies | `*/read`; Azure Resource Graph queries need `Microsoft.ResourceGraph/resources/read` and return only resources the account can read |
| Explicit linked-subscription validation | `Microsoft.Resources/subscriptions/read` on each referenced destination subscription; it must be readable, enabled, and in the active tenant before automatic inclusion |
| Management groups | `Microsoft.Management/managementGroups/read` |
| RBAC | `Microsoft.Authorization/roleAssignments/read`, `roleDefinitions/read` |
| Managed identity resources and attachments | Resource Graph and resource read access to the identity and its consumers in assessed subscriptions; missing links outside readable scope cannot be ruled out |
| Grant-specific management operations | `Microsoft.Insights/eventtypes/values/read` for the subscription Activity Log; only successful events with matching assignment and principal evidence are attributed |
| Azure resource PIM | `roleEligibilityScheduleInstances/read`, `roleAssignmentScheduleInstances/read`, `roleManagementPolicyAssignments/read` |
| Policy | policy assignments/definitions/set definitions/exemptions read; `Microsoft.Authorization/policyEnrollments/read` only when an Enroll-mode assignment reaches an assessed subscription |
| Azure Policy States and Azure Policy Enablement States | Two independent Azure Resource Graph queries (`Microsoft.ResourceGraph/resources/read` and read access to the queried compliance data). The second runs only for assigned Defender plan or Sentinel onboarding checks. [Resource Graph can silently omit inaccessible resources](https://learn.microsoft.com/azure/governance/resource-graph/overview#permissions-in-azure-resource-graph); a completed query without a matching record does not prove compliance. |
| Cost | budgets, Cost Management alerts, scheduled actions, and referenced action-group read |
| Monitor | resource diagnostic settings/categories, subscription Activity Log diagnostic settings, activity log alerts, scheduled query rules, `Microsoft.Insights/metricAlerts/read` for consumption rule configuration, action groups, Activity Log read |
| Defender | `Microsoft.Security/pricings/read` for `CloudPosture` and `AI`. AI-related assessments use `Microsoft.ResourceGraph/resources/read` and visibility of `Microsoft.Security/assessments` (`Microsoft.Security/assessments/read`). Resource Graph can omit inaccessible rows; no match is not a healthy result. |
| AI configuration | Cognitive Services deployments/RAI policies, Search/ML/resource read |
| AI service endpoint names | `Microsoft.CognitiveServices/accounts/read` or `Microsoft.Search/searchServices/read` on the exact resource, only when its Resource Graph row omits the endpoint; the same read already covered by `Reader`. AIxSec keeps only the documented endpoint hostnames, never keys, paths, or query strings, and does not resolve or probe them |
| Foundry projects | `Microsoft.CognitiveServices/accounts/projects/read` on each project-capable Foundry account |
| Foundry App Insights connection metadata | Azure Resource Graph read access; AIxSec projects only category, sharing flag, and `metadata.ResourceId`, never target or credentials |
| Application Insights component metadata | `Microsoft.Insights/components/read` for exact referenced components |
| Microsoft Entra diagnostic routing | Tenant-scoped `microsoft.aadiam/diagnosticsettings/read`; AIxSec uses the published category contract and requires no diagnostic-settings write role |
| API Management API defaults | `Microsoft.ApiManagement/service/apis/read` at each named APIM instance |
| Hosted application evidence | Existing scoped AI role assignment/definition and managed identity reads; Azure Resource Graph visibility of `Microsoft.Web/sites`, `Microsoft.Web/sites/slots`, `Microsoft.App/containerApps` and referenced `Microsoft.App/managedEnvironments`. A projected `Microsoft.ServiceLinker/linkers` row can contribute an exact reference if indexed. No app configuration list actions, connector REST lists, environment values, key operations or probes. An empty or blocked projection does not justify granting additional roles. |
| API Management safe backend metadata | Azure Resource Graph access for a best-effort server-side projection of `Microsoft.ApiManagement/service/backends` route fields; the child type is not documented in the Resource Graph supported-type list, so empty results are inconclusive. AIxSec does not call the backend list REST operation because it can return credential and proxy-secret fields |
| API Management product/workspace boundary | `Microsoft.ApiManagement/service/products/read` and `Microsoft.ApiManagement/service/workspaces/read` at each named APIM instance |
| Optional API Management static policy routing | `Microsoft.ApiManagement/service/policies/read`, `service/apis/policies/read`, `service/apis/operations/read`, and `service/apis/operations/policies/read` at the named APIM instance; enabled only with `--include-apim-policy-routing` |
| Workspace retention | `Microsoft.OperationalInsights/workspaces/read`, `Microsoft.OperationalInsights/workspaces/tables/read` |
| Workspace data export rules | `Microsoft.OperationalInsights/workspaces/dataExports/read` |
| Export delivery metrics | `Microsoft.Insights/metrics/read` on the workspace |
| Sentinel | `Microsoft.SecurityInsights` onboarding states, data connectors, and alert rules read |

`Reader` at each source and automatically linked subscription is a usual live baseline, not a universal requirement or guarantee. Equivalent narrower reads are supported. `Microsoft Sentinel Reader`, `Security Reader`, and `Cost Management Reader` are optional starting points only for those evidence families. Management-group evidence requires readable management-group scope.

An APIM HTTP 422 or `ManagementApiRequestFailed` result is a rejected management read, not evidence that the identity lacks a grant. Repeat the documented read at the exact named service and API version, then inspect service state, provider health, and the matching Activity Log entry if it still fails. Do not broaden access solely from that status.

APIM policy XML can contain sensitive configuration. The default scan does not request it. Only use `--include-apim-policy-routing` with approval to receive that XML. A complete empty collection is distinct from a failed or malformed read at the named service, API or operation. AIxSec parses static routes and supported control declarations in memory, discards the XML and does not follow linked content, resolve named values, execute expressions or send API requests through the gateway.

The scanner's read access is separate from a workload's runtime permissions. If **Hosted AI applications** is incomplete, review the named inventory, role, identity or app projection first. Do not give the scanner the application's data role or access to its settings to resolve missing metadata.

## Log Analytics

Query/data access and configuration metadata are separate:

- Query execution: `Microsoft.OperationalInsights/workspaces/query/read`.
- Permitted table data: legacy `Microsoft.OperationalInsights/workspaces/query/<table>/read` or granular `Microsoft.OperationalInsights/workspaces/tables/data/read`, as applicable.
- Workspace metadata: `Microsoft.OperationalInsights/workspaces/read`.
- Table plan/retention metadata: `Microsoft.OperationalInsights/workspaces/tables/read`.
- Data export rules: `Microsoft.OperationalInsights/workspaces/dataExports/read`.
- Rule delivery metrics: `Microsoft.Insights/metrics/read`.
- Application Insights aggregate tables: permitted data reads for `AppDependencies`, `AppRequests`, `AppTraces`, `AppExceptions`, and `AppEvents`.
- Microsoft Entra aggregate tables: permitted data reads for `AuditLogs`, `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, and `AADManagedIdentitySignInLogs`.

`Log Analytics Data Reader` is the minimum built-in starting point for workspace query/data access. The broader `Log Analytics Reader` includes `*/read`, can query workspace data, and can read monitoring settings. A custom role can separate the exact metadata and table data required by the approved scope.

`AppGenAIContent` can contain prompts, responses, tool arguments, or other sensitive content. AIxSec reads table metadata only and never queries that table. Content access can require protected-table permissions such as `Privileged Monitoring Data Reader`; those permissions are not required for AIxSec's metadata assessment.

Cross-subscription or centralized workspaces need access at the destination. Explicit and all-accessible scans automatically include the owning subscription only after Azure Resource Manager proves it is readable, enabled, and in the active tenant. AIxSec queries only source-filtered aggregate counts and timestamps through the normal Analytics query endpoint. It does not issue billed Basic/Auxiliary `/search` queries.

## Microsoft Graph

HTTP 401 is an authentication failure, not a request for a role. A read that
explicitly returned `InteractionRequired` or `TokenCreatedWithOutdatedPolicies`
requires a fresh approved interactive sign-in. Other 401s retain their own
diagnosis. A failed optional name lookup preserves the typed object ID and
assignments. A 403 alone does not identify a missing grant; a 404 does not
show that the object was deleted. A linked subscription in a different tenant
requires its own authorized operator to verify delivery, not a change to the
source's diagnostic setting.

| Check | Least relevant delegated permission |
|---|---|
| Conditional Access policies | `Policy.Read.All` |
| Sign-ins | `AuditLog.Read.All` |
| Applied CA policy details in sign-ins | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Authentication registration | `AuditLog.Read.All` plus a supported delegated Microsoft Entra role; AIxSec uses the tenant list report once and keeps only targeted privileged-user evidence |
| Active tenant name (optional) | Delegated `User.Read` can read the basic organization profile; no directory-wide read is required for this label |
| Targeted user display names | `User.ReadBasic.All` for other users' basic profile; `User.Read` covers only the signed-in user |
| Targeted service-principal / managed-identity display names | `Application.Read.All` |
| Enterprise app and same-tenant app registration owners | `Application.Read.All` |
| Group owners | `GroupMember.Read.All` |
| Display names on limited owner records | `User.ReadBasic.All` for users; `Application.Read.All` for service principals |
| Targeted group / foreign-group display names | `Group.ReadBasic.All` or another endpoint-supported group read permission |
| Targeted device display names | `Device.Read.All` |
| Privileged group typed transitive members | `GroupMember.ReadBasic.All` or `GroupMember.Read.All`; `User.ReadBasic.All` is also needed when user display fields must be populated rather than ID-only |
| Conditional Access policy groups for a targeted privileged user | `User.Read.All` or `GroupMember.Read.All` for `/users/{id}/transitiveMemberOf`; `Member.Read.Hidden` can be required only for hidden memberships |

Graph also requires supported Entra roles and licenses. A 403, missing field,
empty retention window, or omitted applied-policy collection for a security
control is reported as a coverage gap. A failed optional display-name lookup
is retained on that principal as a naming limitation instead; the full object
ID and ARM principal type remain usable evidence.

Typical role prerequisites depend on the Graph evidence: `Reports Reader`
commonly supports sign-in/report access. The riskyUsers API requires
`IdentityRiskyUser.Read.All`, Microsoft Entra ID P2, and a supported role such
as Global Reader, Security Operator, Security Reader, or Security
Administrator. Delegated scopes, tenant consent, licensing, API availability,
user state, and API-specific supported roles remain separate requirements; no
role substitutes for a missing token scope. Global Administrator is neither
required by AIxSec nor proof that a specific Graph read succeeded.

AIxSec uses exact typed object-ID reads for referenced principals only:
`/users/{id}`, `/groups/{id}`, `/servicePrincipals/{id}`, and `/devices/{id}`.
The `$select` list is limited to object ID, display name, and the minimum
type-specific context. For a service principal that context includes
`appDisplayName` and `alternativeNames` on the same read, so no extra call or
permission is needed; only a managed identity's exact ARM resource IDs from
`alternativeNames` are kept, never its other alias strings. It never uses the
application/client ID as the
service-principal object ID and never enumerates the whole directory.
`Directory.Read.All` can satisfy several reads as a broader fallback, but
AIxSec does not require or request it when narrower type-specific permissions
are sufficient. An ID-only or unreadable optional name remains an identity
label limitation, not an `UNKNOWN` RBAC/PIM decision.

For referenced groups and service principals, AIxSec reads the paged
`/groups/{id}/owners` and `/servicePrincipals/{id}/owners` relationships with
`$select=id,displayName`, `$count=true` and `ConsistencyLevel: eventual`.
Recent changes may not be visible immediately. It uses
`/applications(appId='{appId}')/owners` only when the application registration
belongs to the active tenant. These lists can return just the type and ID.
One targeted typed name lookup can fill in a missing name without following
ownership recursively. Graph v1.0 can omit service principals as group owners;
some Exchange, distribution and synchronized groups do not expose owners.
An empty result is not a declaration that an object is unowned. Denied,
incomplete, skipped and unavailable reads remain distinct. `--skip-graph`
excludes these Graph calls, not Azure management-plane evidence.

For the active tenant label, AIxSec first checks `tenantDisplayName` on the
active CLI account and matching account-list entries in the same cloud. If
absent it tries [the exact organization](https://learn.microsoft.com/graph/api/organization-get)
(`GET /v1.0/organization/{tenantId}?$select=id,displayName`, omitted with
`--skip-graph`), then the paged
[ARM tenants list](https://learn.microsoft.com/rest/api/resources/tenants/list)
(`GET /tenants?api-version=2022-12-01`). Only the active tenant's matching
label is kept. Failure to read this label or an optional owner name is not
a coverage gap or a request to grant access. Owner relationships and
assessment reads are evaluated separately.

AIxSec reuses the active Azure CLI cloud and tenant. It does not install a
Graph PowerShell module, start `Connect-MgGraph`, prompt for consent, or change
the identity. Authentication registration is collected from the paged
`/reports/authenticationMethods/userRegistrationDetails` list only when
privileged user targets exist. A failed or partial tenant report produces one
tenant-scoped coverage gap; successful targeted records from earlier pages are
retained, other users are not exported, and missing/invalid targeted records
remain `UNKNOWN`.

Azure Owner does not grant Microsoft Graph consent and does not automatically confer cross-subscription workspace-context access. At its own resource scope, Owner/Reader-style resource permissions can allow resource-context logs when the workspace access-control mode and table permissions permit it. AIxSec evaluates the actual readable query result and continues independent ARM checks when Graph or workspace evidence is denied.

## Missing permissions in the report

The last item in the report's left navigation, **Missing permissions**, is for
the person running AIxSec. It lists this scan's own reads that could not
complete, not changes to customer resources and not historical Activity Log or
sign-in denials, which are customer activity; the view only notes how many it
left out. It is shown on every report, including a clean one, and is
built from the saved coverage gaps and failed source rows, so refreshing an
older `report.json` adds it without a rescan.

- Records for the same read and scope are one item; different scopes stay
  separate. The navigation count is only the **Permissions to request** group,
  so 0 doesn't mean every read completed; groups with items are still listed.
- **Permissions to request** needs an explicit, recognized error about a read
  AIxSec actually performs. Azure's standard `AuthorizationFailed` message
  names the exact action ("does not have authorization to perform action
  '…' over scope '…'"). The item requests that action only when all of these
  hold:
  - it's a `*/read` operation. AIxSec's transport allows no other Azure
    Resource Manager operation: its only other requests are Azure Resource
    Graph and Log Analytics queries, covered below;
  - it belongs to the resource provider the check reads, for example
    `Microsoft.Security` for Defender for Cloud, or the resource's own
    provider for a read of one resource;
  - it isn't a key, secret, password, credential, token, certificate or
    connection-string read;
  - the read ran at one subscription, resource group, resource or management
    group, and the error names that scope or one inside it.

  Anything else, such as a write or any `/action`, another provider's
  operation, a missing or different scope, or a read across a list of
  subscriptions or the tenant, is listed under **Blocked, cause not
  confirmed** with the reason it isn't requested.
- Reader is offered only for a `*/read` control-plane action, because Reader
  grants `*/read` and nothing else. Querying Log Analytics takes two grants:
  `Microsoft.OperationalInsights/workspaces/query/read` to run the query and
  the data action `Microsoft.OperationalInsights/workspaces/tables/data/read`
  for each table it reads. Reader has no data actions, so these items ask for
  Log Analytics Data Reader or an equivalent custom role, never Reader and not
  the broader Log Analytics Reader. Azure returns the same error when a scope
  is invalid, so the approver's Access control (IAM) > Check access settles
  which applies. Roles are granted by an Owner, User Access Administrator or
  Role Based Access Control Administrator, or activated in Privileged
  Identity Management.
- Microsoft Graph (Microsoft Entra data) and Azure Resource Graph (Azure
  resource inventory) are different services. Azure Resource Graph queries
  need `Microsoft.ResourceGraph/resources/read` and return only resources the
  account can read. AIxSec runs them across the selected subscriptions
  together, so a failed query names no single place to grant access: it is
  never a request, and the item points to the per-subscription reads in the
  Source manifest instead.
- A Microsoft Graph error that says the token is missing a required scope is
  a request only for a check with a documented, named permission in the
  Microsoft Graph table above, for example `IdentityRiskyUser.Read.All` for
  risky users, `Policy.Read.All` for Conditional Access policies and
  `AuditLog.Read.All` for privileged users' sign-ins. The applied
  Conditional Access details inside sign-ins separately need
  `Policy.Read.All` or `Policy.Read.ConditionalAccess` and a role that can
  read Conditional Access data; the item notes that, but a sign-in error
  doesn't show them missing. Without a documented permission the error is
  **Blocked, cause not confirmed**.
- Never a permission request: a deny assignment (**Blocked by a deny
  assignment**; a new role doesn't override it, Access control (IAM) > Deny
  assignments shows it, and the item's request asks whoever manages it whether
  your account should be excluded), a refusal on a later page after earlier
  pages were read, a generic 403,
  `LinkedAuthorizationFailed`, or a message AIxSec doesn't recognize, even
  with the `AuthorizationFailed` code (**Blocked, cause not confirmed**).
- AIxSec signs in with Azure CLI. Azure CLI receives only the Microsoft Graph
  scopes Microsoft preauthorizes for it. Consent in your tenant, a new sign-in
  or a directory role does not add a scope to its tokens. The item gives a
  copyable request for the Microsoft Entra administrator, says who reviews app
  consent (Cloud Application Administrator, Application Administrator or
  Privileged Role Administrator) and who assigns or makes Microsoft Entra roles
  eligible (Privileged Role Administrator), and the portal fallback when Azure
  CLI can't get the scope, in the Microsoft Entra admin center: ID
  Protection > Risky users (at least Security Reader), Entra ID > Conditional
  Access > Policies (at least Security Reader), or Entra ID > Monitoring &
  health > Sign-in logs (at least Reports Reader). Supported roles and
  licences (Microsoft Entra ID P2 for risky users, P1 or P2 for sign-in logs)
  are listed as also required, not as proven gaps. The report never asks you
  to request, print or inspect a token.
- **Sign-in and tenant** covers expired sessions and subscriptions in another
  tenant (`InvalidAuthenticationTokenTenant`). AIxSec never switches tenants.
  When log routes send into a workspace in that subscription, the item lists
  each exact route (source, diagnostic setting, log types, workspace,
  `AzureActivity` for Activity Log exports, and the scan's lookback period)
  and a request for the destination tenant's authorized workspace operator to
  check whether those records arrived. A separate scan of the destination
  subscription doesn't show that. The source's skipped-route record is shown
  under the same item only when every skipped route from that source goes into
  that subscription; it is never counted as a second permission.
- **Directory lookup misses** are optional Microsoft Graph display-name lookups
  that didn't match that object type and ID in the signed-in tenant. They ask for
  no grant, retry or new sign-in. AIxSec doesn't search other tenants, so it
  doesn't show whether the object was deleted or belongs to another tenant;
  the report keeps the principal type and object ID that Azure returned.
- **Not attempted** comes from how the read was recorded (a skipped read,
  `--skip-graph`, explicit-subscription scope, or a linked destination that
  wasn't included), never from the wording of an error.
- **Blocked, cause not confirmed**, **Incomplete reads to retry**, **Directory
  lookup misses** and **Not attempted** never ask for access. A 401, 403 or
  `UNKNOWN` alone does not prove a missing grant. A read recorded as
  incomplete with no error is listed under **Blocked, cause not confirmed**,
  so it is never reported as complete.
- Reasons, requests and route consequences are written from validated facts
  (the read, scope and ID, status and code, the validated action and the
  route) in AIxSec's own words. The service's raw error text, which can name
  the signed-in account or its object ID, isn't repeated in this view or its
  copy text. The saved evidence in `report.json` and the Source manifest is
  unchanged.

Each item names the read, the scope with its ID, the error and what the scan
could not verify, then, where they apply, who decides, plain-text steps or a
next check, and how to confirm the next run read it. The scope shows its type
(for example User, Tenant or Subscription) and a name only when the report's
own records name that exact scope; otherwise it shows the full ID alone. An
application (client) ID is never named from a user or service-principal
record. **Affected** links a read of one user, group or service principal only
to findings about that same object; a sign-in or Conditional Access
group-membership read links only the MFA finding that used it. For example, a
throttled sign-in read links that user's MFA finding, which says whether any
sign-in records were kept and to run AIxSec again later; no permission change
is indicated. **Request to send**, with
a copy button, appears only on items with something to ask: a **Permissions to
request** item, a deny assignment's owner, or the other tenant's operator
under **Sign-in and tenant**. Steps contain no commands built from
report data, and never sign you out, switch your subscription or show a
token. After a role change, wait up to 10 minutes and rerun with the same
options in the same tenant; if the read is still denied, sign in again (on
your own computer `az login` with the same account; in Azure Cloud Shell,
restart Cloud Shell). Confirm in the new report's Classic report >
Governance & evidence > Source manifest > Show all source records that the
row for the same component and scope shows Assessed; a read missing from the
manifest didn't run, which is not a pass. Only when no group has an item does
the view show **Nothing to request**, with how many recorded reads completed,
rather than claiming every check passed. AIxSec needs read access only; don't
request Owner or administrator roles to run it.

## No automated grants

AIxSec does not assign roles, consent Graph permissions, enable providers, onboard Sentinel, enable Defender, alter diagnostic settings, or change retention.
