# Least-privilege permission matrix

AIxSec accepts partial visibility and reports every inaccessible component. Do not grant broad rights solely to make every check pass.

## Azure management plane

| Evidence | Relevant read operations |
|---|---|
| Resources and dependencies | `*/read`, Resource Graph query |
| Explicit linked-subscription validation | `Microsoft.Resources/subscriptions/read` on each referenced destination subscription; it must be readable, enabled, and in the active tenant before automatic inclusion |
| Management groups | `Microsoft.Management/managementGroups/read` |
| RBAC | `Microsoft.Authorization/roleAssignments/read`, `roleDefinitions/read` |
| Azure resource PIM | `roleEligibilityScheduleInstances/read`, `roleAssignmentScheduleInstances/read`, `roleManagementPolicyAssignments/read` |
| Policy | policy assignments/definitions/set definitions/exemptions read |
| Cost | budgets, Cost Management alerts, scheduled actions, and referenced action-group read |
| Monitor | diagnostic settings/categories, activity log alerts, scheduled query rules, action groups, Activity Log read |
| Defender | `Microsoft.Security/assessments/read`, `Microsoft.Security/pricings/read` |
| AI configuration | Cognitive Services deployments/RAI policies, Search/ML/resource read |
| Foundry projects | `Microsoft.CognitiveServices/accounts/projects/read` on each project-capable Foundry account |
| Foundry App Insights connection metadata | Azure Resource Graph read access; AIxSec projects only category, sharing flag, and `metadata.ResourceId`, never target or credentials |
| Application Insights component metadata | `Microsoft.Insights/components/read` for exact referenced components |
| Microsoft Entra diagnostic routing | Tenant-scoped `microsoft.aadiam/diagnosticsettings/read` and `microsoft.aadiam/diagnosticsettingscategories/read`; no diagnostic-settings write role is required |
| API Management AI relationship | `Microsoft.ApiManagement/service/apis/read` at each named APIM instance; no backend, credential, policy-body, key, or request-data read |
| Workspace retention | `Microsoft.OperationalInsights/workspaces/read`, `Microsoft.OperationalInsights/workspaces/tables/read` |
| Workspace data export rules | `Microsoft.OperationalInsights/workspaces/dataExports/read` |
| Export delivery metrics | `Microsoft.Insights/metrics/read` on the workspace |
| Sentinel | `Microsoft.SecurityInsights` onboarding states, data connectors, and alert rules read |

`Reader` at each source and automatically linked subscription is a usual live baseline, not a universal requirement or guarantee. Equivalent narrower reads are supported. `Microsoft Sentinel Reader`, `Security Reader`, and `Cost Management Reader` are optional starting points only for those evidence families. Management-group evidence requires readable management-group scope.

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

Cross-subscription or centralized workspaces need access at the destination. An explicit scan automatically includes the owning subscription only after Azure Resource Manager proves it is readable, enabled, and in the active tenant. AIxSec queries only source-filtered aggregate counts and timestamps through the normal Analytics query endpoint. It does not issue billed Basic/Auxiliary `/search` queries.

## Microsoft Graph

| Check | Least relevant delegated permission |
|---|---|
| Conditional Access policies | `Policy.Read.All` |
| Sign-ins | `AuditLog.Read.All` |
| Applied CA policy details in sign-ins | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Authentication registration | `AuditLog.Read.All` plus a supported delegated Microsoft Entra role; AIxSec uses the tenant list report once and keeps only targeted privileged-user evidence |
| Display names and optional group membership | `Directory.Read.All` |

Graph also requires supported Entra roles and licenses. A 403, missing field, empty retention window, or omitted applied-policy collection is reported as a coverage gap.

Typical role prerequisites depend on the Graph evidence: `Reports Reader` commonly supports sign-in/report access and `Security Reader` supports security/risk evidence, but delegated scopes, tenant consent, licensing, API availability, user state, and API-specific supported roles still apply. Neither role is a substitute for the delegated permission. Global Administrator is neither required by AIxSec nor proof that a specific Graph report returned evidence.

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
