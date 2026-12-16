# Least-privilege permission matrix

AIxSec accepts partial visibility and reports every inaccessible component. Do not grant broad rights solely to make every check pass.

## Azure management plane

| Evidence | Relevant read operations |
|---|---|
| Resources and dependencies | `*/read`, Resource Graph query |
| Management groups | `Microsoft.Management/managementGroups/read` |
| RBAC | `Microsoft.Authorization/roleAssignments/read`, `roleDefinitions/read` |
| Azure resource PIM | `roleEligibilityScheduleInstances/read`, `roleAssignmentScheduleInstances/read`, `roleManagementPolicyAssignments/read` |
| Policy | policy assignments/definitions/set definitions/exemptions read |
| Cost | budgets, Cost Management alerts, scheduled actions, and referenced action-group read |
| Monitor | diagnostic settings/categories, activity log alerts, scheduled query rules, action groups, Activity Log read |
| Defender | `Microsoft.Security/assessments/read`, `Microsoft.Security/pricings/read` |
| AI configuration | Cognitive Services deployments/RAI policies, Search/ML/resource read |
| API Management AI relationship | `Microsoft.ApiManagement/service/apis/read` at each named APIM instance; no backend, credential, policy-body, key, or request-data read |
| Sentinel | workspaces/tables plus `Microsoft.SecurityInsights` onboarding states, data connectors, and alert rules read |

Reader often covers resource configuration, but Authorization, Policy, Security, Sentinel, Cost, and management-group evidence can require additional explicit read permissions.

## Log Analytics

`Log Analytics Reader` on each approved workspace queried by AIxSec. Cross-subscription or centralized workspaces need access in their owning subscription/tenant. AIxSec queries only aggregate counts and timestamps.

## Microsoft Graph

| Check | Least relevant delegated permission |
|---|---|
| Conditional Access policies | `Policy.Read.All` |
| Sign-ins | `AuditLog.Read.All` |
| Applied CA policy details in sign-ins | `Policy.Read.All` or `Policy.Read.ConditionalAccess` in addition to sign-in access |
| Risky users | `IdentityRiskyUser.Read.All` |
| Authentication registration | `AuditLog.Read.All` plus a supported delegated Microsoft Entra role |
| Display names and optional group membership | `Directory.Read.All` |

Graph also requires supported Entra roles and licenses. A 403, missing field, empty retention window, or omitted applied-policy collection is reported as a coverage gap.

Azure Owner does not grant Microsoft Graph consent or Log Analytics query access. AIxSec continues independent ARM checks when Graph or workspace queries are denied.

## No automated grants

AIxSec does not assign roles, consent Graph permissions, enable providers, onboard Sentinel, enable Defender, alter diagnostic settings, or change retention.
