# Least-privilege permission matrix

AIxSec accepts partial visibility and reports every inaccessible component. Do not grant broad rights solely to make every check pass.

## Azure management plane

| Evidence | Relevant read operations |
|---|---|
| Resources and dependencies | `*/read`, Resource Graph query |
| Explicit linked-subscription validation | `Microsoft.Resources/subscriptions/read` on each referenced destination subscription; it must be readable, enabled, and in the active tenant before automatic inclusion |
| Management groups | `Microsoft.Management/managementGroups/read` |
| RBAC | `Microsoft.Authorization/roleAssignments/read`, `roleDefinitions/read` |
| Managed identity resources and attachments | Resource Graph and resource read access to the identity and its consumers in assessed subscriptions; missing links outside readable scope cannot be ruled out |
| Grant-specific management operations | `Microsoft.Insights/eventtypes/values/read` for the subscription Activity Log; only successful events with matching assignment and principal evidence are attributed |
| Azure resource PIM | `roleEligibilityScheduleInstances/read`, `roleAssignmentScheduleInstances/read`, `roleManagementPolicyAssignments/read` |
| Policy | policy assignments/definitions/set definitions/exemptions read |
| Cost | budgets, Cost Management alerts, scheduled actions, and referenced action-group read |
| Monitor | resource diagnostic settings/categories, subscription Activity Log diagnostic settings, activity log alerts, scheduled query rules, action groups, Activity Log read |
| Defender | `Microsoft.Security/assessments/read`, `Microsoft.Security/pricings/read` |
| AI configuration | Cognitive Services deployments/RAI policies, Search/ML/resource read |
| Foundry projects | `Microsoft.CognitiveServices/accounts/projects/read` on each project-capable Foundry account |
| Foundry App Insights connection metadata | Azure Resource Graph read access; AIxSec projects only category, sharing flag, and `metadata.ResourceId`, never target or credentials |
| Application Insights component metadata | `Microsoft.Insights/components/read` for exact referenced components |
| Microsoft Entra diagnostic routing | Tenant-scoped `microsoft.aadiam/diagnosticsettings/read`; AIxSec uses the published category contract and requires no diagnostic-settings write role |
| API Management API defaults | `Microsoft.ApiManagement/service/apis/read` at each named APIM instance |
| API Management safe backend metadata | Azure Resource Graph access for a best-effort server-side projection of `Microsoft.ApiManagement/service/backends` route fields; the child type is not documented in the Resource Graph supported-type list, so empty results are inconclusive. AIxSec does not call the backend list REST operation because it can return credential and proxy-secret fields |
| API Management product/workspace boundary | `Microsoft.ApiManagement/service/products/read` and `Microsoft.ApiManagement/service/workspaces/read` at each named APIM instance |
| Optional API Management static policy routing | `Microsoft.ApiManagement/service/policies/read`, `service/apis/policies/read`, `service/apis/operations/read`, and `service/apis/operations/policies/read` at the named APIM instance; enabled only with `--include-apim-policy-routing` |
| Workspace retention | `Microsoft.OperationalInsights/workspaces/read`, `Microsoft.OperationalInsights/workspaces/tables/read` |
| Workspace data export rules | `Microsoft.OperationalInsights/workspaces/dataExports/read` |
| Export delivery metrics | `Microsoft.Insights/metrics/read` on the workspace |
| Sentinel | `Microsoft.SecurityInsights` onboarding states, data connectors, and alert rules read |

`Reader` at each source and automatically linked subscription is a usual live baseline, not a universal requirement or guarantee. Equivalent narrower reads are supported. `Microsoft Sentinel Reader`, `Security Reader`, and `Cost Management Reader` are optional starting points only for those evidence families. Management-group evidence requires readable management-group scope.

An APIM HTTP 422 or `ManagementApiRequestFailed` result is a rejected management read, not evidence that the identity lacks a grant. Repeat the documented read at the exact named service and API version, then inspect service state, provider health, and the matching Activity Log entry if it still fails. Do not broaden access solely from that status.

APIM policy XML can contain sensitive configuration. The default scan does not request it. The optional flag reads the policy collection at the same service/API/operation scope so a successful empty collection is distinct from a failed or malformed provider response; inline XML is used only for in-memory static route extraction. Linked policy content, fragments, dynamic expressions, credentials, named-value contents, and runtime requests are never fetched or evaluated.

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

| Check | Least relevant delegated permission |
|---|---|
| Conditional Access policies | `Policy.Read.All` |
| Sign-ins | `AuditLog.Read.All` |
| Applied CA policy details in sign-ins | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Authentication registration | `AuditLog.Read.All` plus a supported delegated Microsoft Entra role; AIxSec uses the tenant list report once and keeps only targeted privileged-user evidence |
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
type-specific context. It never uses the application/client ID as the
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

AIxSec reuses the active Azure CLI cloud and tenant. It does not install a
Graph PowerShell module, start `Connect-MgGraph`, prompt for consent, or change
the identity. Authentication registration is collected from the paged
`/reports/authenticationMethods/userRegistrationDetails` list only when
privileged user targets exist. A failed or partial tenant report produces one
tenant-scoped coverage gap; successful targeted records from earlier pages are
retained, other users are not exported, and missing/invalid targeted records
remain `UNKNOWN`.

Azure Owner does not grant Microsoft Graph consent and does not automatically confer cross-subscription workspace-context access. At its own resource scope, Owner/Reader-style resource permissions can allow resource-context logs when the workspace access-control mode and table permissions permit it. AIxSec evaluates the actual readable query result and continues independent ARM checks when Graph or workspace evidence is denied.

## No automated grants

AIxSec does not assign roles, consent Graph permissions, enable providers, onboard Sentinel, enable Defender, alter diagnostic settings, or change retention.
