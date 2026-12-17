from __future__ import annotations


def least_privilege_read(component: str) -> str:
    lowered = component.lower()
    if "graph authentication registration" in lowered:
        return (
            "AuditLog.Read.All plus a supported delegated Microsoft Entra "
            "role for the tenant registration report."
        )
    if "graph" in lowered:
        return "The specific Microsoft Graph read scope documented for the requested check."
    if "microsoft entra diagnostic" in lowered:
        return (
            "Tenant-scoped microsoft.aadiam/diagnosticsettings/read and "
            "microsoft.aadiam/diagnosticsettingscategories/read."
        )
    if "foundry projects" in lowered:
        return "Microsoft.CognitiveServices/accounts/projects/read on the named Foundry account."
    if "foundry app insights connection" in lowered:
        return "Azure Resource Graph read access for safe Foundry connection metadata."
    if "application insights components" in lowered:
        return "Microsoft.Insights/components/read for the exact referenced component."
    if "application insights aggregate ingestion" in lowered:
        return (
            "Log Analytics Data Reader or equivalent workspaces/query/read plus "
            "permitted App* table data access on the named workspace."
        )
    if "microsoft entra aggregate ingestion" in lowered:
        return (
            "Log Analytics Data Reader or equivalent workspaces/query/read plus "
            "permitted AuditLogs and AAD sign-in table data access on the named workspace."
        )
    if "linked subscription visibility" in lowered:
        return "Microsoft.Resources/subscriptions/read for the exact referenced destination subscription."
    if "log analytics data export metrics" in lowered:
        return "Microsoft.Insights/metrics/read on the named Log Analytics workspace."
    if "log analytics data export" in lowered:
        return "Microsoft.OperationalInsights/workspaces/dataExports/read on the named workspace."
    if "log analytics tables" in lowered:
        return "Microsoft.OperationalInsights/workspaces/read and workspaces/tables/read on the named workspace."
    if (
        "log analytics aggregate ingestion" in lowered
        or "log analytics query" in lowered
        or "sentinel health" in lowered
    ):
        return (
            "Log Analytics Data Reader or equivalent workspaces/query/read plus "
            "permitted table data access on the named workspace."
        )
    if "log analytics workspaces" in lowered:
        return "Microsoft.OperationalInsights/workspaces/read on the named workspace."
    if "sentinel" in lowered:
        return "The specific Microsoft.SecurityInsights read operation at the named workspace."
    if "pim" in lowered or "rbac" in lowered or "role" in lowered:
        return "Microsoft.Authorization role/PIM read operations at the named scope."
    if "policy" in lowered:
        return "Azure Policy assignment, definition, exemption, and state read operations."
    if "api management api relationship" in lowered:
        return "Microsoft.ApiManagement/service/apis/read at the named API Management instance."
    if "cost" in lowered or "budget" in lowered:
        return "Cost Management budget, alert, or scheduled-action read at the named scope."
    if "defender" in lowered:
        return "Microsoft.Security pricing and assessment read operations."
    if "diagnostic" in lowered or "monitor" in lowered or "activity" in lowered:
        return "Azure Monitor diagnostic, alert, action-group, or Activity Log read operations."
    if "management group" in lowered:
        return "Management-group read only when tenant-wide scope is intentionally requested."
    if "inventory" in lowered or "resource" in lowered:
        return "Azure Resource Graph and resource read access for the named subscription."
    return "The provider-specific read operation at the named scope."


def access_guidance(component: str, category: str) -> dict[str, str]:
    lowered = component.lower()
    if category == "OUT_OF_SCOPE":
        return {
            "portal_path": "Review the scan scope and the named relationship in the report.",
            "safe_next_step": "No permission change is implied. Expand scope only when explicitly intended.",
        }
    if category in {"THROTTLED", "TRANSIENT"}:
        return {
            "portal_path": "Azure service health / Activity log for the named provider and scope.",
            "safe_next_step": "Retry the same read later with Retry-After; do not broaden permissions.",
        }
    if category == "AUTHENTICATION_REQUIRED":
        return {
            "portal_path": "Azure CLI active account or the configured Microsoft identity session.",
            "safe_next_step": "Refresh the intended login, verify tenant/subscription, and rerun without choosing another identity.",
        }
    if "graph authentication registration" in lowered:
        return {
            "portal_path": (
                "Microsoft Entra admin center > Protection > "
                "Authentication methods > Activity"
            ),
            "safe_next_step": (
                "Retry the tenant report with the current intended Azure CLI "
                "tenant. UnknownError does not prove missing privilege; verify "
                "endpoint availability, licensing, access policy, and user "
                "state without granting roles automatically."
            ),
        }
    if "graph" in lowered or "conditional" in lowered:
        return {
            "portal_path": "Microsoft Entra admin center > Monitoring & health / Protection",
            "safe_next_step": "Verify the documented Graph scope and supported delegated role; do not grant tenant-wide admin by default.",
        }
    if "microsoft entra diagnostic" in lowered:
        return {
            "portal_path": "Microsoft Entra admin center > Monitoring & health > Diagnostic settings",
            "safe_next_step": (
                "Grant only tenant-scoped microsoft.aadiam diagnostic-settings "
                "and category read operations; no write role is required by AIxSec."
            ),
        }
    if "pim" in lowered or "rbac" in lowered or "role" in lowered:
        return {
            "portal_path": "Azure portal > named scope > Access control (IAM); Microsoft Entra ID > PIM",
            "safe_next_step": "Confirm the minimum role-assignment/PIM read operation at the exact scope.",
        }
    if "policy" in lowered:
        return {
            "portal_path": "Azure portal > Policy > Assignments / Compliance; Azure Monitor > Activity log",
            "safe_next_step": "Inspect the exact assignment, definition/member, effect, exemption, and policy state.",
        }
    if "api management api relationship" in lowered:
        return {
            "portal_path": "Azure portal > named API Management service > APIs; service > Network",
            "safe_next_step": "Grant only Microsoft.ApiManagement/service/apis/read at the named instance, rerun, and verify gateway ingress separately from backend privacy.",
        }
    if "log analytics" in lowered or "sentinel health" in lowered:
        return {
            "portal_path": "Azure portal > named Log Analytics workspace > Access control / Tables / Logs",
            "safe_next_step": (
                "Verify the exact workspace metadata, query, table-data, export-rule, "
                "or metrics read named by the gap; Sentinel access is not required for "
                "independent workspace checks."
            ),
        }
    if "sentinel" in lowered:
        return {
            "portal_path": "Azure portal > named Microsoft Sentinel workspace > Access control",
            "safe_next_step": "Verify only the named Microsoft.SecurityInsights read operation.",
        }
    if "diagnostic" in lowered:
        return {
            "portal_path": "Azure portal > named workspace/resource > Access control / Diagnostic settings / Logs",
            "safe_next_step": "Verify workspace/resource read access and source-specific routing without enabling sensitive payload logging.",
        }
    return {
        "portal_path": "Azure portal > named subscription/resource > Access control and Activity log",
        "safe_next_step": "Verify the provider's least-privilege read operation at the exact scope.",
    }
