# Implementation references

API shapes, versions, permissions, and recommendations were grounded against current Microsoft Learn and REST specifications at implementation time. The Cyphora article is included as external operational context and cross-checked against the official sources below.

- [Azure Resource Graph REST query](https://learn.microsoft.com/azure/governance/resource-graph/first-query-rest-api)
- [Resource Graph pagination](https://learn.microsoft.com/azure/governance/resource-graph/concepts/paging-results)
- [Azure Resource Manager throttling](https://learn.microsoft.com/azure/azure-resource-manager/management/request-limits-and-throttling)
- [Role assignments list for scope](https://learn.microsoft.com/rest/api/authorization/role-assignments/list-for-scope)
- [Role eligibility schedule instances](https://learn.microsoft.com/rest/api/authorization/role-eligibility-schedule-instances/list-for-scope)
- [Role management policy assignments](https://learn.microsoft.com/rest/api/authorization/role-management-policy-assignments/list-for-scope)
- [Conditional Access policies](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies)
- [Conditional Access risk conditions](https://learn.microsoft.com/graph/api/resources/conditionalaccessconditionset) and [configured grant controls](https://learn.microsoft.com/graph/api/resources/conditionalaccessgrantcontrols)
- [Sign-ins](https://learn.microsoft.com/graph/api/signin-list)
- [Risky users list](https://learn.microsoft.com/graph/api/riskyuser-list?view=graph-rest-1.0)
- [Risky user states](https://learn.microsoft.com/graph/api/resources/riskyuser?view=graph-rest-1.0)
- [Get a user by object ID](https://learn.microsoft.com/graph/api/user-get?view=graph-rest-1.0)
- [Get a group by object ID](https://learn.microsoft.com/graph/api/group-get?view=graph-rest-1.0)
- [Get a service principal by object ID](https://learn.microsoft.com/graph/api/serviceprincipal-get?view=graph-rest-1.0)
- [List group owners and group coverage limitations](https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0)
- [List service principal owners](https://learn.microsoft.com/graph/api/serviceprincipal-list-owners?view=graph-rest-1.0)
- [List application owners by application ID](https://learn.microsoft.com/graph/api/application-list-owners?view=graph-rest-1.0)
- [Advanced query parameters for directory objects](https://learn.microsoft.com/graph/aad-advanced-queries)
- [List a user's transitive group memberships](https://learn.microsoft.com/graph/api/user-list-transitivememberof?view=graph-rest-1.0)
- [Microsoft Graph permissions and limited member information](https://learn.microsoft.com/graph/permissions-overview#limited-information-returned-for-inaccessible-member-objects)
- [Authentication registration details](https://learn.microsoft.com/graph/api/authenticationmethodsroot-list-userregistrationdetails)
- [Authentication registration resource fields](https://learn.microsoft.com/graph/api/resources/userregistrationdetails?view=graph-rest-1.0)
- [Authentication registration direct item read](https://learn.microsoft.com/graph/api/userregistrationdetails-get?view=graph-rest-1.0)
- [Azure Cloud Shell features and preinstalled modules](https://learn.microsoft.com/azure/cloud-shell/features)
- [Azure AI Services policy reference](https://learn.microsoft.com/azure/ai-services/policy-reference)
- [Foundry model deployment policy](https://learn.microsoft.com/azure/foundry/how-to/model-deployment-policy)
- [Azure AI Search policy reference](https://learn.microsoft.com/azure/search/policy-reference)
- [Configure Search diagnostic logging in the portal](https://learn.microsoft.com/azure/search/search-monitor-enable-logging)
- [Search OperationLogs and the AzureDiagnostics table](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-search-searchservices-logs)
- [Azure Machine Learning policy reference](https://learn.microsoft.com/azure/machine-learning/policy-reference)
- [Azure Policy assignment structure](https://learn.microsoft.com/azure/governance/policy/concepts/assignment-structure)
- [Azure Policy effect evaluation order](https://learn.microsoft.com/azure/governance/policy/concepts/effect-basics#order-of-evaluation)
- [Azure Policy exemption structure](https://learn.microsoft.com/azure/governance/policy/concepts/exemption-structure)
- [Azure Activity Log schema](https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log-schema)
- [API Management virtual networking](https://learn.microsoft.com/azure/api-management/virtual-network-concepts)
- [API Management inbound private endpoints](https://learn.microsoft.com/azure/api-management/private-endpoint)
- [API Management APIs list](https://learn.microsoft.com/rest/api/apimanagement/api/list-by-service)
- [API Management set-backend-service policy](https://learn.microsoft.com/azure/api-management/set-backend-service-policy)
- [API Management backend entities and pools](https://learn.microsoft.com/azure/api-management/backends)
- [API Management backend list REST contract](https://learn.microsoft.com/rest/api/apimanagement/backend/list-by-service?view=rest-apimanagement-2024-05-01)
- [API Management service policy list](https://learn.microsoft.com/rest/api/apimanagement/policy/list-by-service?view=rest-apimanagement-2024-05-01)
- [API Management API policy list](https://learn.microsoft.com/rest/api/apimanagement/api-policy/list-by-api?view=rest-apimanagement-2024-05-01)
- [API Management operation policy list](https://learn.microsoft.com/rest/api/apimanagement/api-operation-policy/list-by-operation?view=rest-apimanagement-2024-05-01)
- [API Management policy scopes and inheritance](https://learn.microsoft.com/azure/api-management/api-management-howto-policies)
- [API Management RBAC permissions](https://learn.microsoft.com/azure/role-based-access-control/permissions/integration#microsoftapimanagement)
- [Resource Graph supported resource types](https://learn.microsoft.com/azure/governance/resource-graph/reference/supported-tables-resources)
- [Azure Policy assignments](https://learn.microsoft.com/rest/api/policy-authorization/policy-assignments/list?view=rest-policy-authorization-2023-04-01)
- [Azure Policy exemptions](https://learn.microsoft.com/rest/api/policy-authorization/policy-exemptions)
- [Azure Policy enrollment structure](https://learn.microsoft.com/azure/governance/policy/concepts/enrollment-structure)
- [Azure Policy applicability](https://learn.microsoft.com/azure/governance/policy/concepts/policy-applicability)
- [Azure AI Services built-in policies](https://learn.microsoft.com/azure/ai-services/policy-reference)
- [Cost Management budgets](https://learn.microsoft.com/rest/api/cost-management/budgets/list)
- [Cost Management alerts](https://learn.microsoft.com/rest/api/cost-management/alerts/list)
- [Cost Management scheduled actions](https://learn.microsoft.com/rest/api/cost-management/scheduled-actions/list-by-scope)
- [Azure Monitor diagnostic settings](https://learn.microsoft.com/rest/api/monitor/diagnostic-settings/list)
- [Azure Monitor metric alerts by subscription](https://learn.microsoft.com/rest/api/monitor/metric-alerts/list-by-subscription?view=rest-monitor-2024-03-01-preview)
- [Supported Cognitive Services account metrics](https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-cognitiveservices-accounts-metrics)
- [Azure Monitor Activity Log](https://learn.microsoft.com/azure/azure-monitor/fundamentals/activity-log)
- [Log Analytics API response and HTTP 200 PartialError](https://learn.microsoft.com/azure/azure-monitor/logs/api/response-format)
- [Kusto union resolution and `isfuzzy`](https://learn.microsoft.com/kusto/query/union-operator?view=microsoft-fabric#parameters)
- [Manage Log Analytics workspace and table access](https://learn.microsoft.com/azure/azure-monitor/logs/manage-access)
- [Log Analytics table retention](https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure)
- [Query Basic and Auxiliary tables](https://learn.microsoft.com/azure/azure-monitor/logs/basic-logs-query)
- [Log Analytics data export rules](https://learn.microsoft.com/azure/azure-monitor/logs/logs-data-export)
- [Data exports list by workspace REST API](https://learn.microsoft.com/rest/api/loganalytics/data-exports/list-by-workspace?view=rest-loganalytics-2025-07-01)
- [Log Analytics workspace export metrics](https://learn.microsoft.com/azure/azure-monitor/reference/supported-metrics/microsoft-operationalinsights-workspaces-metrics)
- [Microsoft Cloud Security Benchmark LT-6](https://learn.microsoft.com/security/benchmark/azure/mcsb-logging-threat-detection#lt-6-configure-log-storage-retention)
- [API Management supported log tables](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-apimanagement-service-logs)
- [Azure Machine Learning workspace supported log tables](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-machinelearningservices-workspaces-logs)
- [Azure Machine Learning workspace table index](https://learn.microsoft.com/azure/azure-monitor/reference/tables/microsoft-machinelearningservices-workspaces)
- [`AMLManagedNetworkEvent` schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/amlmanagednetworkevent)
- [`AmlComputeClusterNodeEvent` schema](https://learn.microsoft.com/azure/azure-monitor/reference/tables/amlcomputeclusternodeevent)
- [`AzureDiagnostics` mode resource list](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azurediagnostics#resources-using-azure-diagnostics-mode)
- [Azure resource-log collection modes](https://learn.microsoft.com/azure/azure-monitor/logs/resource-logs#destinations)
- [Azure ML online endpoint supported log tables](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-machinelearningservices-workspaces-onlineendpoints-logs)
- [Azure AI Services diagnostic logging](https://learn.microsoft.com/azure/ai-services/diagnostic-logging)
- [Microsoft Foundry logging overview (external operational context)](https://cyphora.io/blog/microsoft-foundry/microsoft-foundry-logging-overview/)
- [Foundry account supported log categories](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-logs)
- [Foundry project supported log categories](https://learn.microsoft.com/azure/azure-monitor/reference/supported-logs/microsoft-cognitiveservices-accounts-projects-logs)
- [Foundry diagnostic logging](https://learn.microsoft.com/azure/foundry/how-to/diagnostic-logging)
- [Foundry agent tracing setup](https://learn.microsoft.com/azure/foundry/observability/how-to/trace-agent-setup)
- [Protect generative AI content in Azure Monitor](https://learn.microsoft.com/azure/azure-monitor/app/protect-sensitive-content)
- [Microsoft Entra diagnostic log options](https://learn.microsoft.com/entra/identity/monitoring-health/concept-diagnostic-settings-logs-options)
- [Microsoft Aadiam diagnostic settings REST specification](https://github.com/Azure/azure-rest-api-specs/blob/main/specification/azureactivedirectory/resource-manager/Microsoft.Aadiam/AzureActiveDirectory/stable/2017-04-01/azureactivedirectory.json)
- [Microsoft Aadiam RBAC read operations](https://learn.microsoft.com/azure/role-based-access-control/permissions/identity#microsoftaadiam)
- [Foundry standard agent setup sample](https://github.com/microsoft-foundry/foundry-samples/tree/main/infrastructure/infrastructure-setup-bicep/41-standard-agent-setup)
- [Extend Sentinel across workspaces and tenants](https://learn.microsoft.com/azure/sentinel/extend-sentinel-across-workspaces-tenants)
- [Microsoft Sentinel REST API versions](https://learn.microsoft.com/azure/sentinel/api-versions)
- [Microsoft Sentinel analytics rule health](https://learn.microsoft.com/azure/sentinel/monitor-analytics-rule-integrity)
- [Microsoft Sentinel connector health](https://learn.microsoft.com/azure/sentinel/monitor-data-connector-health)
- [Microsoft Sentinel health table operations and statuses](https://learn.microsoft.com/azure/sentinel/health-table-reference)
- [Microsoft Sentinel ingestion delay](https://learn.microsoft.com/azure/sentinel/ingestion-delay)
- [Defender for Cloud assessments](https://learn.microsoft.com/rest/api/defenderforcloud/assessments/list)
- [Defender for Cloud Resource Graph queries](https://learn.microsoft.com/azure/defender-for-cloud/resource-graph-samples)
- [Defender plan name filters](https://learn.microsoft.com/rest/api/defenderforcloud/pricings/list?view=rest-defenderforcloud-2024-01-01)
- [Read an individual Defender pricing plan](https://learn.microsoft.com/rest/api/defenderforcloud/pricings/get?view=rest-defenderforcloud-2024-01-01)
- [Activity Log interval and selector syntax](https://learn.microsoft.com/rest/api/monitor/activity-logs/list?view=rest-monitor-2015-04-01)
- [Azure ML compute types and linked resource IDs](https://learn.microsoft.com/azure/templates/microsoft.machinelearningservices/workspaces/computes)
- [Read an action group by ID](https://learn.microsoft.com/rest/api/monitor/action-groups/get?view=rest-monitor-2021-09-01)
- [Defender for Cloud AI security posture](https://learn.microsoft.com/azure/defender-for-cloud/ai-security-posture)
- [Defender for Cloud AI threat protection](https://learn.microsoft.com/azure/defender-for-cloud/ai-threat-protection)
- [Azure AI Services deployments](https://learn.microsoft.com/rest/api/aiservices/accountmanagement/deployments/list)
- [Azure AI Search management REST API](https://learn.microsoft.com/azure/search/search-manage-rest)
- [Disable local authentication](https://learn.microsoft.com/azure/ai-services/disable-local-auth)
- [Azure Key Vault security](https://learn.microsoft.com/azure/key-vault/general/security-features)
- [Cloud Adoption Framework: secure an AI platform](https://learn.microsoft.com/azure/cloud-adoption-framework/ai/platform/security)
- [Azure Landing Zone design areas](https://learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone/design-areas)

Additional advisory benchmark:

- [CIS Control 8: Audit Log Management](https://cas.docs.cisecurity.org/en/latest/source/Controls8/) — Safeguard 8.10 is displayed as an advisory 90-day comparison, not as a universal AIxSec policy.

## Landscape architecture icons

The offline architectural diagram uses Microsoft artwork, not AIxSec branding.
These icons remain Microsoft's property and are subject to Microsoft's terms,
not the repository's MIT license.

- [Azure architecture icons and terms](https://learn.microsoft.com/en-us/azure/architecture/icons/):
  [Azure Public Service Icons V25](https://arch-center.azureedge.net/icons/Azure_Public_Service_Icons_V25.zip)
  for Azure scopes, services and principal types.
- [Microsoft Entra architecture icons and terms](https://learn.microsoft.com/en-us/entra/architecture/architecture-icons):
  [October 2023 package](https://download.microsoft.com/download/3/1/a/31a56038-856a-4489-88e4-ee5a1c4352be/Microsoft%20Entra%20architecture%20icons%20-%20Oct%202023.zip)
  for the Microsoft Entra ID tenant.

Use the icons in architectural diagrams, training materials or documentation.
Keep the product name near the icon and its appearance as in Azure. Do not
crop, flip, rotate, distort, change the shape or use them to represent your
own product. Do not use Entra icons in marketing communications.

`aixsec/reporting/landscape/icons.js` embeds selected SVGs with namespaced
identifiers. Rings indicate assessment state without recoloring the artwork.
Mapping uses ARM type and kind, scope or principal type and subtype, not a
display name. Deployments and unmapped types use a neutral AIxSec glyph.
Neither the scanner nor the generated report downloads icons.
