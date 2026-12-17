from __future__ import annotations


def least_privilege_read(component: str) -> str:
    lowered = component.lower()
    if "graph risky users" in lowered:
        return (
            "IdentityRiskyUser.Read.All plus a supported delegated "
            "Microsoft Entra role and Microsoft Entra ID P2 licensing."
        )
    if "graph conditional access group membership" in lowered:
        return (
            "User.Read.All or GroupMember.Read.All for another user's "
            "transitive group memberships; Member.Read.Hidden can be "
            "required for hidden memberships."
        )
    if "graph privileged group membership" in lowered:
        return (
            "GroupMember.ReadBasic.All or GroupMember.Read.All for typed "
            "transitive group members; Member.Read.Hidden can be required "
            "for hidden memberships."
        )
    if "graph user resolution" in lowered:
        return (
            "User.ReadBasic.All for another user's basic display fields; "
            "User.Read only covers the signed-in user's own profile."
        )
    if "graph service principal resolution" in lowered:
        return (
            "Application.Read.All for the exact service-principal object ID."
        )
    if "graph group resolution" in lowered:
        return (
            "Group.ReadBasic.All or another endpoint-supported group read "
            "permission for the exact group object ID."
        )
    if "graph device resolution" in lowered:
        return "Device.Read.All for the exact device object ID."
    if "graph authentication registration" in lowered:
        return (
            "AuditLog.Read.All plus a supported delegated Microsoft Entra "
            "role for the tenant registration report."
        )
    if "graph" in lowered:
        return "The specific Microsoft Graph read scope documented for the requested check."
    if "microsoft entra diagnostic" in lowered:
        return (
            "Tenant-scoped microsoft.aadiam/diagnosticsettings/read; "
            "AIxSec evaluates the published category contract."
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
    if "api management safe backend metadata" in lowered:
        return (
            "Azure Resource Graph read access for the server-side projected "
            "Microsoft.ApiManagement/service/backends route fields."
        )
    if "api management api defaults" in lowered:
        return (
            "Microsoft.ApiManagement/service/apis/read at the named API "
            "Management instance."
        )
    if "api management api operations" in lowered:
        return (
            "Microsoft.ApiManagement/service/apis/operations/read at the named "
            "API Management instance."
        )
    if "api management" in lowered and "policy routes" in lowered:
        if "operation" in lowered:
            return (
                "Microsoft.ApiManagement/service/apis/operations/policies/read "
                "at the named API Management instance."
            )
        if "api policy" in lowered:
            return (
                "Microsoft.ApiManagement/service/apis/policies/read at the "
                "named API Management instance."
            )
        return (
            "Microsoft.ApiManagement/service/policies/read at the named API "
            "Management instance."
        )
    if "api management product scope metadata" in lowered:
        return (
            "Microsoft.ApiManagement/service/products/read at the named API "
            "Management instance."
        )
    if "api management workspace scope metadata" in lowered:
        return (
            "Microsoft.ApiManagement/service/workspaces/read at the named API "
            "Management instance."
        )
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
    if category == "EXCLUDED_DESTINATION":
        return {
            "portal_path": "Review the linked-destination decision and selected scan scope.",
            "safe_next_step": "No permission change is implied. Include the destination only when the assessment scope intentionally covers it.",
        }
    if category == "LINKED_DESTINATION_UNVERIFIED":
        return {
            "portal_path": "Review the linked-destination decision, subscription state, tenant match, and selected scan scope.",
            "safe_next_step": "Establish why the destination was not included before calling it excluded, unreadable, or unsupported; do not broaden access from an unresolved decision.",
        }
    if (
        "graph authentication registration" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Protection > "
                "Authentication methods > Activity"
            ),
            "safe_next_step": (
                "Verify AuditLog.Read.All in the current token, the "
                "supported delegated role, report availability, license, "
                "and user state. UnknownError or HTTP 403 does not prove "
                "missing registration or justify a tenant-wide admin grant."
            ),
        }
    if (
        "graph conditional access group membership" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Users > named privileged "
                "user > Groups; Conditional Access > named policy"
            ),
            "safe_next_step": (
                "Verify User.Read.All or GroupMember.Read.All for the "
                "targeted user's transitive memberships and "
                "Member.Read.Hidden only when hidden membership applies. "
                "Retry only the named user/policy groups; do not enumerate "
                "the directory or grant a blanket directory role."
            ),
        }
    if (
        "graph privileged group membership" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Groups > named privileged "
                "group > Members"
            ),
            "safe_next_step": (
                "Verify GroupMember.ReadBasic.All or GroupMember.Read.All "
                "for the typed transitive-member read and "
                "Member.Read.Hidden only for hidden memberships. Retry the "
                "named group without broad directory enumeration."
            ),
        }
    if (
        "graph risky users" in lowered
        and category == "GRAPH_PERMISSION_OR_SCOPE"
    ):
        return {
            "portal_path": (
                "Microsoft Entra admin center > Protection > Risky users"
            ),
            "safe_next_step": (
                "Verify IdentityRiskyUser.Read.All in the current token, "
                "a supported role such as Global Reader or Security "
                "Reader/Operator/Administrator, Microsoft Entra ID P2, "
                "and the active tenant. A role does not add a missing "
                "token scope."
            ),
        }
    if (
        "api management" in lowered
        and category == "PROVIDER_MANAGEMENT_ERROR"
    ):
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Activity log"
            ),
            "safe_next_step": (
                "Repeat the documented read at the exact named service "
                "and API version, then inspect service state, provider "
                "health, and the matching Activity Log entry. HTTP 422 or "
                "ManagementApiRequestFailed does not prove a missing "
                "grant; do not broaden access solely from this result."
            ),
        }
    if (
        "api management" in lowered
        and category
        in {"AUTHORIZATION_DENIED", "FORBIDDEN_AMBIGUOUS"}
    ):
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Policies / Access control"
            ),
            "safe_next_step": (
                "Verify the exact component-specific APIM read named by "
                "this gap at the exact service. Preserve independent API "
                "default, backend, policy, and ingress evidence; do not "
                "grant a broader APIM role automatically."
            ),
        }
    if category == "SCANNER_REQUEST_ERROR":
        return {
            "portal_path": "Review the scanner request contract and provider API version/filter.",
            "safe_next_step": "Correct the request shape and rerun; do not broaden permissions to compensate for a rejected filter or parameter.",
        }
    if category == "PROVIDER_MANAGEMENT_ERROR":
        return {
            "portal_path": "Azure portal > named provider/resource > Activity log and provider health.",
            "safe_next_step": "Retry the same management read and inspect the provider operation; do not infer an RBAC denial from the management API wrapper error.",
        }
    if category == "BAD_REQUEST_UNCLASSIFIED":
        return {
            "portal_path": "Review the exact provider API request, version, resource type, and Activity log.",
            "safe_next_step": "Keep the evidence unknown until the bad request is reproduced and classified; do not change access from a generic HTTP 400.",
        }
    if category == "GRAPH_PERMISSION_OR_SCOPE":
        return {
            "portal_path": "Microsoft Entra admin center > Monitoring & health / Protection; verify the active Graph token context.",
            "safe_next_step": "Verify the exact Microsoft Graph scope, supported role, license, and tenant. This is separate from Azure RBAC.",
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
    if category == "REQUEST_REJECTED_AMBIGUOUS":
        if "api management" not in lowered:
            return {
                "portal_path": (
                    "Azure portal > named resource/provider > Activity log"
                ),
                "safe_next_step": (
                    "Repeat the documented read at the same scope and API "
                    "version, then inspect provider health, resource state, and "
                    "the matching Activity Log entry if it still fails. The "
                    "rejected request does not prove a missing grant; do not "
                    "broaden access solely from this result."
                ),
            }
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Activity log"
            ),
            "safe_next_step": (
                "Repeat the documented read at the exact named service and API "
                "version, then inspect service state, provider health, and the "
                "matching Activity Log entry if it still fails. HTTP 422 or "
                "ManagementApiRequestFailed does not prove a missing grant; do "
                "not broaden access solely from this result."
            ),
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
    if "graph risky users" in lowered:
        return {
            "portal_path": (
                "Microsoft Entra admin center > Protection > "
                "Risky users"
            ),
            "safe_next_step": (
                "Verify IdentityRiskyUser.Read.All in the current token, "
                "a supported role such as Global Reader or Security "
                "Reader/Operator/Administrator, and Microsoft Entra ID P2. "
                "A tenant admin role does not add a missing token scope."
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
                "read; no category or write operation is required by AIxSec."
            ),
        }
    if "pim" in lowered or "rbac" in lowered or "role" in lowered:
        return {
            "portal_path": "Azure portal > named scope > Access control (IAM); Microsoft Entra ID > PIM",
            "safe_next_step": "Confirm the minimum role-assignment/PIM read operation at the exact scope.",
        }
    if "api management" in lowered:
        return {
            "portal_path": (
                "Azure portal > named API Management service > APIs / "
                "Backends / Policies / Network"
            ),
            "safe_next_step": (
                "Verify the exact documented APIM read named by this gap. "
                "Keep API defaults, projected backend metadata, optional policy "
                "inspection, and gateway ingress as independent checks; do not "
                "grant broader access automatically."
            ),
        }
    if "policy" in lowered:
        return {
            "portal_path": "Azure portal > Policy > Assignments / Compliance; Azure Monitor > Activity log",
            "safe_next_step": "Inspect the exact assignment, definition/member, effect, exemption, and policy state.",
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
