import json
import unittest

from aixsec.assessment.guidance import enrich_customer_action_payload
from aixsec.assessment.operator_access import build_operator_access
from aixsec.scope import directory_names, describe_reference, principal_name, report_principals, report_scope_names, scope_names

SIGNED = "10000000-0000-0000-0000-000000000001"
OTHER = "20000000-0000-0000-0000-000000000002"
SUB = "/subscriptions/30000000-0000-0000-0000-000000000003"
DEST = "/subscriptions/40000000-0000-0000-0000-000000000004"
SPARE = "/subscriptions/50000000-0000-0000-0000-000000000005"
THIRD = "/subscriptions/60000000-0000-0000-0000-000000000006"
WORKSPACE = DEST + "/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law"


def payload(gaps=(), sources=(), findings=(), events=(), names=None):
    return {
        "metadata": {
            "tenant_id": SIGNED, "generated_at": "2026-12-18T10:00:00Z", "lookback_days": 30,
            "scope_names": names or {SUB: "Research", f"/tenants/{SIGNED}": "Contoso"},
        },
        "coverage_gaps": list(gaps),
        "sources": list(sources),
        "findings": list(findings),
        "access_events": list(events),
    }


def gap(component, scope, code, status, reason):
    return {"component": component, "scope": scope, "error_code": code, "http_status": status, "reason": reason}


def denial(action, scope=SUB):
    return (
        f"The client 'scanner@contoso.example' with object id '{SIGNED}' does not have authorization to perform action "
        f"'{action}' over scope '{scope}' or the scope is invalid. If access was recently granted, please refresh your credentials."
    )


def route(finding_id, source, workspace, *, mismatch=True, status="UNREADABLE"):
    return {
        "finding_id": finding_id, "control": "Sentinel ingestion", "resource_id": source,
        "subscription_id": source.split("/")[2],
        "guidance": {"customer_route_tenant_mismatch": mismatch, "customer_route_lookback_days": 30},
        "evidence": [{"data": {
            "workspace_id": workspace, "destination_status": status,
            "diagnostic_setting_id": source + "/providers/microsoft.insights/diagnosticSettings/to-soc",
            "enabled_categories": ["Administrative", "Security"],
        }}],
    }


def tenant_gap(scope=DEST):
    return gap("Linked Subscription Visibility", scope, "InvalidAuthenticationTokenTenant", 401, (
        "The access token is from the wrong issuer 'https://sts.windows.net/" + SIGNED + "/'. "
        "It must match the tenant 'https://sts.windows.net/" + OTHER + "/' associated with this subscription."
    ))


def skip_gap(source=SUB):
    return gap("Cross-subscription Log Analytics Route", source, "LINKED_DESTINATION_NOT_INCLUDED", None, "Linked workspace subscription was not scanned.")


class OperatorAccessTests(unittest.TestCase):
    def assert_no_commands(self, result):
        for item in result["items"]:
            for step in item["steps"]:
                self.assertEqual(set(step), {"label", "text"})
        text = json.dumps(result)
        for unsafe in ("get-access-token", "az logout", "az account set", "--subscription", "--tenant"):
            self.assertNotIn(unsafe, text)

    def test_clean_scan_counts_only_the_reads_it_recorded(self):
        result = build_operator_access(payload(
            sources=[{"component": "Defender for Cloud Assessments", "scope": SUB, "complete": True}],
            events=[{"origin": "ACTIVITY_LOG", "explicit_denial": True}],
        ))

        self.assertEqual(result["items"], [])
        self.assertEqual(result["missing_permission_count"], 0)
        self.assertEqual(result["historical_event_count"], 1)
        self.assertEqual((result["read_count"], result["complete_read_count"]), (1, 1))
        self.assertEqual(build_operator_access(payload())["read_count"], 0)

    def test_named_azure_action_is_requested_at_its_scope_with_reader_only_for_read_actions(self):
        result = build_operator_access(payload(gaps=[
            gap("Defender for Cloud Assessments", SUB, "AuthorizationFailed", 403, denial("Microsoft.Security/assessments/read")),
        ]))

        self.assertEqual(result["missing_permission_count"], 1)
        defender = next(it for it in result["items"] if it["component"] == "Defender for Cloud Assessments")
        self.assertEqual((defender["group"], defender["kind"], defender["role"]), ("MISSING_PERMISSION", "AZURE_ROLE", "Reader"))
        self.assertEqual(defender["permission"], "Microsoft.Security/assessments/read")
        self.assertIn("subscription Research (30000000-0000-0000-0000-000000000003)", defender["request"])
        self.assertIn("Reader grants every */read action", defender["notes"][0])
        self.assertIn("scope is invalid", defender["notes"][-1])
        self.assertIn("up to 10 minutes", defender["steps"][2]["text"])
        self.assertIn("restart Cloud Shell", defender["steps"][3]["text"])
        self.assertIn("Source manifest", defender["confirm"])
        self.assertIn(f"scope {SUB} must show Assessed", defender["confirm"])
        self.assertIn("Contoso (" + SIGNED + ")", defender["confirm"])
        self.assert_no_commands(result)

    def test_denials_that_do_not_name_a_missing_grant_are_never_requests(self):
        result = build_operator_access(payload(gaps=[
            gap("Defender for Cloud Assessments", SUB, "DenyAssignmentAuthorizationFailed", 403, (
                "The client 'scanner@contoso.example' has permission to perform action 'Microsoft.Security/assessments/read' "
                "on scope '" + SUB + "'; however, the access is denied because of the deny assignment with name 'stack-protect' and Id 'x'."
            )),
            gap("API Management API Relationships", SUB, "AuthorizationFailed", 403, "API relationship read did not complete; raw provider response was not retained."),
            gap("Log Analytics Query", SPARE, "Forbidden", 403, "The provided credentials have insufficient access to perform the requested operation."),
            gap("Linked Subscription Visibility", THIRD, "LinkedAuthorizationFailed", 403, "The client has permission to perform action 'x' on scope 'y'; however, the linked subscription is not authorized."),
            gap("Azure Policy States", SUB, "AuthorizationFailed", 403, "Page 2 authorization failure after earlier policy-state rows were retained. " + denial("Microsoft.PolicyInsights/policyStates/read")),
        ]))

        self.assertEqual(result["missing_permission_count"], 0)
        groups = {it["component"]: (it["group"], it["kind"]) for it in result["items"]}
        self.assertEqual(groups["Defender for Cloud Assessments"], ("DENIED", "DENY_ASSIGNMENT"))
        self.assertEqual(groups["API Management API Relationships"], ("UNCONFIRMED", ""))
        self.assertEqual(groups["Log Analytics Query"], ("UNCONFIRMED", ""))
        self.assertEqual(groups["Linked Subscription Visibility"], ("UNCONFIRMED", ""))
        self.assertEqual(groups["Azure Policy States"], ("UNCONFIRMED", "PARTIAL_DENIED"))
        deny = next(it for it in result["items"] if it["group"] == "DENIED")
        self.assertIn("deny assignment stack-protect", deny["request"])
        self.assertIn("Don't request a new role", deny["steps"][1]["text"])
        logs = next(it for it in result["items"] if it["component"] == "Log Analytics Query")
        self.assertIn("Log Analytics Data Reader", logs["permission"])
        self.assertNotIn("Log Analytics Reader", json.dumps(result))
        self.assertEqual(next(g for g in result["groups"] if g["key"] == "DENIED")["count"], 1)
        self.assert_no_commands(result)

    def test_graph_denial_without_a_named_scope_is_not_counted_as_a_missing_permission(self):
        result = build_operator_access(payload(gaps=[
            gap("Graph Group Membership", "60000000-0000-0000-0000-000000000006", "Authorization_RequestDenied", 403,
                "Insufficient privileges to complete the operation."),
        ]))

        self.assertEqual(result["missing_permission_count"], 0)
        [item] = result["items"]
        self.assertEqual(item["group"], "UNCONFIRMED")
        self.assertEqual((item["permission"], item["request"], item["steps"]), ("", "", []))

    def test_scope_marker_only_in_older_gap_and_source_rows_is_one_scoped_request(self):
        marker = "You cannot perform the requested operation, required scopes are missing in the token."
        result = build_operator_access(payload(
            gaps=[gap("Graph Risky Users", f"/tenants/{SIGNED}", "Forbidden", 403, marker)],
            sources=[{"component": "Graph Risky Users", "scope": f"/tenants/{SIGNED}", "complete": False, "error": marker}],
            events=[{"origin": "SCANNER_COVERAGE_GAP", "explicit_denial": False, "reason": "Graph read was denied."}],
        ))

        self.assertEqual(result["missing_permission_count"], 1)
        self.assertEqual(result["historical_event_count"], 0)
        [item] = result["items"]
        self.assertEqual((item["kind"], item["records"]), ("TOKEN_SCOPE", 2))
        self.assertEqual(item["reason"], "Microsoft Graph refused the read and said the access token is missing a required scope.")
        self.assertEqual(item["permission"], "IdentityRiskyUser.Read.All")
        self.assertEqual(len(item["prerequisites"]), 2)
        self.assertIn("Cloud Application Administrator", item["approver"])
        self.assertIn("can't add a Microsoft Graph scope", item["approver"])
        self.assertIn("Privileged Role Administrator", item["approver"])
        self.assertIn("Microsoft Graph Risky Users", item["request"])
        self.assertIn("ID Protection > Risky users", item["request"])
        self.assertIn("ID Protection > Risky users, signed in as at least Security Reader", item["steps"][1]["text"])
        self.assertIn(f"Graph Risky Users row for scope /tenants/{SIGNED} must show Assessed", item["confirm"])
        self.assert_no_commands(result)

    def test_pim_provider_responses_are_not_grant_requests(self):
        records = [
            gap("PIM roleAssignmentScheduleInstances", "/", "InsufficientPermissions", 400, "Schedule blocked"),
            gap("PIM roleEligibilityScheduleInstances", "/", "InsufficientPermissions", 400, "Schedule blocked"),
            gap("PIM roleManagementPolicyAssignments", "/", "InvalidResource", 400, "Resource rejected"),
            gap("Other read", SUB, "InsufficientPermissions", 400, "Unclassified"),
        ]
        result = build_operator_access(payload(gaps=records))
        self.assertEqual(result["missing_permission_count"], 0)
        self.assertCountEqual([it["category"] for it in result["items"]], [
            "PIM_SCHEDULE_REFUSED", "PIM_SCHEDULE_REFUSED", "PIM_INVALID_RESOURCE", "BAD_REQUEST_UNCLASSIFIED",
        ])
        for item in result["items"]:
            if item["scope"] == "/":
                self.assertEqual(item["scope_type"], "Azure root scope")
                self.assertIn("not the tenant root management group", " ".join(item["notes"]))
                self.assertFalse(item["request"] or item["permission"])
                self.assertIn("scope", item["safe_next_step"])

    def test_wrong_tenant_subscription_carries_its_exact_routes_to_the_destination_operator(self):
        result = build_operator_access(payload(
            gaps=[tenant_gap(), skip_gap(), skip_gap(SPARE),
                  gap("Defender for Cloud Assessments", DEST, "AuthorizationFailed", 403, "Authorization failed.")],
            findings=[route("route-1", SUB, WORKSPACE)],
        ))

        tenant = next(it for it in result["items"] if it["kind"] == "TENANT")
        self.assertIn("verify delivery", tenant["safe_next_step"])
        self.assertEqual((tenant["group"], tenant["destination_tenant"], tenant["finding_ids"]), ("SIGN_IN", OTHER, ["route-1"]))
        self.assertEqual([c["scope"] for c in tenant["consequences"]], [SUB])
        [line] = tenant["routes"]
        self.assertEqual(
            (line["source_name"], line["setting"], line["categories"], line["workspace_name"], line["tables"], line["lookback_days"], line["window_end"]),
            ("Research", "to-soc", ["Administrative", "Security"], "law", ["AzureActivity"], 30, "2026-12-18"),
        )
        self.assertIn("From subscription Research (30000000-0000-0000-0000-000000000003), diagnostic setting to-soc: "
                      f"Administrative, Security to workspace law ({WORKSPACE}), table AzureActivity, the 30 days before 2026-12-18.", tenant["request"])
        self.assertIn(f"authorized operator in tenant {OTHER}", tenant["request"])
        self.assertIn("wouldn't show this", tenant["request"])
        self.assertIn("authorized operator of the destination workspace", tenant["steps"][0]["text"])
        remaining = sorted((it["component"], it["scope"]) for it in result["items"] if it is not tenant)
        self.assertEqual(remaining, [("Cross-subscription Log Analytics Route", SPARE), ("Defender for Cloud Assessments", DEST)])
        self.assertEqual(result["missing_permission_count"], 0)
        self.assert_no_commands(result)

    def test_source_with_routes_to_different_destinations_keeps_its_skip_separate(self):
        result = build_operator_access(payload(
            gaps=[tenant_gap(), skip_gap()],
            findings=[
                route("route-1", SUB, WORKSPACE),
                route("route-2", SUB, THIRD + "/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/other", mismatch=False),
            ],
        ))

        tenant = next(it for it in result["items"] if it["kind"] == "TENANT")
        self.assertEqual(tenant["finding_ids"], ["route-1"])
        self.assertEqual([r["workspace_name"] for r in tenant["routes"]], ["law"])
        self.assertEqual(tenant["consequences"], [])
        self.assertIn(("Cross-subscription Log Analytics Route", SUB), [(it["component"], it["scope"]) for it in result["items"]])

    def test_incomplete_read_without_an_error_is_listed_once_and_never_as_a_permission(self):
        result = build_operator_access(payload(
            gaps=[gap("Azure Policy States", SUB, "TIMEOUT", None, "Request timed out after 60 seconds")],
            sources=[
                {"component": "Defender for Cloud Pricing", "scope": SUB, "complete": False, "error": None},
                {"component": "Azure Policy States", "scope": SUB, "complete": False, "error": None},
                {"component": "Inventory", "scope": SUB, "complete": True},
            ],
        ))

        by_component = {it["component"]: it for it in result["items"]}
        self.assertEqual(set(by_component), {"Defender for Cloud Pricing", "Azure Policy States"})
        pricing = by_component["Defender for Cloud Pricing"]
        self.assertEqual((pricing["group"], pricing["kind"], pricing["records"]), ("UNCONFIRMED", "NO_ERROR", 1))
        self.assertIn("no error or coverage gap", pricing["reason"])
        self.assertEqual(by_component["Azure Policy States"]["records"], 1)
        self.assertEqual((result["read_count"], result["complete_read_count"]), (3, 1))
        self.assertEqual(result["missing_permission_count"], 0)

    def test_lookup_that_ran_and_found_nothing_is_not_a_skip_a_grant_or_a_retry(self):
        principal = "70000000-0000-0000-0000-000000000007"
        other = "80000000-0000-0000-0000-000000000008"
        graph = "https://graph.microsoft.com/v1.0/servicePrincipals/"
        result = build_operator_access(payload(
            gaps=[
                gap("Microsoft Graph", f"/tenants/{SIGNED}", "GRAPH_SKIPPED", None, "Graph collection was explicitly skipped; identity controls are UNKNOWN."),
                gap("Management Groups", SUB[15:], "SCOPE_RESTRICTED", None, "Tenant-wide management-group enumeration was intentionally skipped because explicit subscriptions were selected."),
                skip_gap(),
            ],
            sources=[
                {"component": "Graph Service Principal Resolution", "scope": principal, "method": "GET", "url": graph + principal, "complete": False,
                 "error": "The exact typed object ID was not found in the active tenant; AIxSec did not attempt a cross-tenant lookup. "
                          "The ARM principal type and full object ID remain available."},
                {"component": "Graph User Resolution", "scope": other, "method": "GET", "url": graph + other, "complete": False,
                 "error": "The typed Microsoft Graph lookup did not return a readable display name. The ARM principal type and full object ID remain available."},
                {"component": "Management Groups", "scope": SUB[15:], "method": "SKIP", "url": "scope-restricted://management-groups", "complete": False,
                 "error": "Tenant-wide management-group enumeration was intentionally skipped because explicit subscriptions were selected."},
            ],
        ))

        by_component = {it["component"]: it for it in result["items"]}
        counts = {g["key"]: g["count"] for g in result["groups"]}
        self.assertEqual((counts["NOT_FOUND"], counts["NOT_ATTEMPTED"], counts["MISSING_PERMISSION"], counts["UNCONFIRMED"]), (1, 3, 0, 1))
        found = by_component["Graph Service Principal Resolution"]
        self.assertEqual((found["group"], found["scope_type"], found["scope_id"], found["scope_id_label"]), ("NOT_FOUND", "Service principal", principal, "Object ID"))
        self.assertEqual((found["permission"], found["request"], found["steps"], found["confirm"], found["approver"], found["prerequisites"]), ("", "", [], "", "", []))
        self.assertIn("in the signed-in tenant", found["reason"])
        self.assertNotIn("did not attempt", found["reason"])
        self.assertIn("Nothing to request, retry or sign in again for", found["safe_next_step"])
        self.assertNotIn("az login", json.dumps(found))
        self.assertEqual(by_component["Graph User Resolution"]["group"], "UNCONFIRMED")
        # Its URL reads a service principal but the component says user: a contradiction keeps only the ID.
        self.assertEqual((by_component["Graph User Resolution"]["scope_type"], by_component["Graph User Resolution"]["scope_name"]), ("Directory object", ""))
        for component in ("Microsoft Graph", "Management Groups", "Cross-subscription Log Analytics Route"):
            self.assertEqual(by_component[component]["group"], "NOT_ATTEMPTED")
        groups = by_component["Management Groups"]
        self.assertEqual((groups["scope_type"], groups["scope_id"], groups["scope_name"], groups["records"]), ("Subscription", SUB[15:], "Research", 2))
        self.assertIn("intentionally skipped", groups["reason"])

    def test_skipped_read_without_a_gap_is_not_attempted_and_asks_for_nothing(self):
        skip_text = "Linked workspace subscription is not readable, so no page was requested."
        refused = "Linked workspace subscription is not readable."
        group_scope = "/providers/Microsoft.Management/managementGroups/mg-research"
        result = build_operator_access(payload(sources=[
            {"component": "Cross-subscription Log Analytics Route", "scope": THIRD, "method": "SKIP",
             "url": "scope-restricted://linked-workspace", "complete": False, "error": skip_text},
            {"component": "PIM Management Group Scope", "scope": group_scope, "method": "SKIP",
             "url": "scope-restricted://management-group-pim", "complete": False},
            {"component": "Linked Subscription Visibility", "scope": DEST, "method": "GET",
             "url": "https://management.azure.com" + DEST, "complete": False, "error": refused},
        ]))

        by_component = {it["component"]: it for it in result["items"]}
        skipped, failed = by_component["Cross-subscription Log Analytics Route"], by_component["Linked Subscription Visibility"]
        self.assertEqual((skipped["group"], skipped["reason"]), ("NOT_ATTEMPTED", skip_text))
        self.assertEqual((skipped["permission"], skipped["request"], skipped["steps"], skipped["confirm"]), ("", "", [], ""))
        self.assertIn("Don't request access based on this item alone", skipped["safe_next_step"])
        silent = by_component["PIM Management Group Scope"]
        self.assertEqual((silent["group"], silent["kind"], silent["reason"]), ("NOT_ATTEMPTED", "", "AIxSec didn't send this request."))
        self.assertEqual(failed["group"], "UNCONFIRMED")
        self.assertNotIn(refused, failed["reason"])
        self.assertEqual(result["missing_permission_count"], 0)

    def test_graph_requests_name_the_documented_scope_for_each_collection_read(self):
        marker = "You cannot perform the requested operation, required scopes are missing in the token."
        user = "90000000-0000-0000-0000-000000000009"
        result = build_operator_access(payload(gaps=[
            gap("Graph Conditional Access", f"/tenants/{SIGNED}", "Forbidden", 403, marker),
            gap("Graph Privileged Sign-ins", user, "Forbidden", 403, marker),
            gap("Graph Example Report", f"/tenants/{SIGNED}", "Forbidden", 403, marker),
        ]))

        by_component = {it["component"]: it for it in result["items"]}
        self.assertEqual(result["missing_permission_count"], 2)
        policies = by_component["Graph Conditional Access"]
        self.assertEqual((policies["kind"], policies["permission"]), ("TOKEN_SCOPE", "Policy.Read.All"))
        self.assertIn("listing Conditional Access policies", policies["notes"][0])
        self.assertIn("Conditional Access Administrator", policies["prerequisites"][0])
        self.assertIn("The documented permission is Policy.Read.All (delegated)", policies["request"])
        self.assertIn("(Entra ID > Conditional Access > Policies)", policies["request"])
        self.assertIn("signed in as at least Security Reader", policies["steps"][1]["text"])
        sign_ins = by_component["Graph Privileged Sign-ins"]
        self.assertEqual((sign_ins["permission"], sign_ins["scope_type"], sign_ins["scope_id_label"]), ("AuditLog.Read.All", "User", "Object ID"))
        self.assertIn("Reports Reader", sign_ins["prerequisites"][0])
        self.assertIn("P1 or P2", sign_ins["prerequisites"][1])
        self.assertIn("Policy.Read.ConditionalAccess", sign_ins["notes"][1])
        self.assertIn("doesn't show them missing", sign_ins["notes"][1])
        self.assertNotIn("Policy.Read", sign_ins["request"])
        self.assertIn("Monitoring & health > Sign-in logs", sign_ins["steps"][1]["text"])
        unnamed = by_component["Graph Example Report"]
        self.assertEqual((unnamed["group"], unnamed["kind"], unnamed["permission"], unnamed["request"]), ("UNCONFIRMED", "SCOPE_UNNAMED", "", ""))
        self.assertNotIn("Microsoft Graph read scope documented", json.dumps(result))
        self.assert_no_commands(result)

    def test_resource_graph_queries_never_become_requests_at_a_list_of_subscriptions(self):
        arg = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"
        both = f"{SUB[15:]},{SPARE[15:]}"
        result = build_operator_access(payload(
            gaps=[
                gap("AI Resource Inventory", both, "AuthorizationFailed", 403, denial("Microsoft.ResourceGraph/resources/read")),
                # A later page of a query across both subscriptions was refused: still no single place to check access.
                gap("AI Dependency Inventory", both, "PARTIAL_PAGINATION", 403, "Resource Graph pagination did not complete"),
                gap("Azure Policy States", SPARE[15:], "AuthorizationFailed", 403, denial("Microsoft.PolicyInsights/policyStates/read", SPARE)),
                # A Resource Graph read recorded at a full subscription path, with a denial for a read its name resembles.
                gap("Azure Policy States", SUB, "AuthorizationFailed", 403, denial("Microsoft.Authorization/policyAssignments/read", SUB)),
                gap("Azure Policy Enablement States", SUB, "AuthorizationFailed", 403, denial("Microsoft.Authorization/policyAssignments/read", SUB)),
            ],
            sources=[{"component": "AI Resource Inventory", "scope": both, "method": "POST", "url": arg, "complete": False, "error": "denied"}],
            names={SUB: "Research", SPARE: "Production", f"/tenants/{SIGNED}": "Contoso"},
        ))

        self.assertEqual(result["missing_permission_count"], 0)
        by_component = {it["component"]: it for it in result["items"]}
        inventory = by_component["AI Resource Inventory"]
        enablement = by_component["Azure Policy Enablement States"]
        self.assertEqual(enablement["group"], "UNCONFIRMED")
        self.assertIn("Microsoft.ResourceGraph/resources/read", enablement["permission"])
        self.assertEqual((inventory["group"], inventory["scope_type"], inventory["scope_name"]), ("UNCONFIRMED", "Subscriptions", "Research, Production"))
        self.assertEqual(inventory["scope_id"], f"{SUB[15:]}, {SPARE[15:]}")
        self.assertIn("across 2 subscriptions", inventory["reason"])
        self.assertIn("Microsoft.ResourceGraph/resources/read", inventory["permission"])
        self.assertIn("Source manifest", inventory["safe_next_step"])
        paged = by_component["AI Dependency Inventory"]
        self.assertEqual((paged["group"], paged["kind"], paged["scope_type"]), ("UNCONFIRMED", "PARTIAL_DENIED", "Subscriptions"))
        self.assertIn("Source manifest", paged["safe_next_step"])
        self.assertNotIn("at this scope", paged["safe_next_step"])
        single = next(it for it in result["items"] if it["scope"] == SPARE[15:])
        self.assertEqual((single["scope_type"], single["scope_name"]), ("Subscription", "Production"))
        queried = next(it for it in result["items"] if it["scope"] == SUB)
        self.assertEqual((queried["group"], queried["kind"]), ("UNCONFIRMED", ""))
        self.assertIn("Microsoft.ResourceGraph/resources/read", queried["permission"])
        self.assertIn("Azure Resource Graph query", queried["reason"])
        for item in result["items"]:
            self.assertEqual((item["request"], item["steps"], item["role"]), ("", [], ""))
        self.assertNotIn("Access control (IAM)", json.dumps(result))

    def test_denials_naming_writes_secrets_other_providers_or_scopes_are_never_requested(self):
        apim = SUB + "/resourceGroups/rg/providers/Microsoft.ApiManagement/service/gateway"
        result = build_operator_access(payload(gaps=[
            gap("Defender for Cloud Assessments", SUB, "AuthorizationFailed", 403, denial("Microsoft.Security/assessments/write")),
            gap("Defender for Cloud Plans", SPARE, "AuthorizationFailed", 403, denial("Microsoft.Security/pricings/read", THIRD)),
            gap("Log Analytics Workspaces", WORKSPACE, "AuthorizationFailed", 403, denial("Microsoft.OperationalInsights/workspaces/sharedKeys/read", WORKSPACE)),
            gap("API Management API Defaults", apim, "AuthorizationFailed", 403, denial("Microsoft.ApiManagement/service/apis/listSecrets/action", apim)),
            gap("Cost Budgets", SUB, "AuthorizationFailed", 403, denial("Microsoft.Storage/storageAccounts/read")),
            gap("Custom Partner Read", THIRD, "AuthorizationFailed", 403, denial("Microsoft.Storage/storageAccounts/read", THIRD)),
            gap("RBAC Assignments", THIRD, "AuthorizationFailed", 403, denial("Microsoft.Authorization/elevateAccess/action", THIRD)),
            gap("Microsoft Entra Diagnostic Settings", f"/tenants/{SIGNED}", "AuthorizationFailed", 403, denial("microsoft.aadiam/diagnosticSettings/read", "/providers/microsoft.aadiam")),
            gap("Activity Log Alerts", DEST, "AuthorizationFailed", 403, "does not have authorization to perform action 'Microsoft.Insights/activityLogAlerts/read'."),
            gap("Scheduled Query Rules", SUB, "TooManyRequests", 429, denial("Microsoft.Insights/scheduledQueryRules/read")),
        ]))

        self.assertEqual(result["missing_permission_count"], 0)
        by_component = {it["component"]: it for it in result["items"]}
        self.assertIn("isn't one of the reads this check performs", by_component["Defender for Cloud Assessments"]["reason"])
        self.assertIn("different scope than this read", by_component["Defender for Cloud Plans"]["reason"])
        for component in ("Log Analytics Workspaces", "API Management API Defaults", "Cost Budgets", "Custom Partner Read", "RBAC Assignments"):
            self.assertIn("isn't one of the reads this check performs", by_component[component]["reason"])
        self.assertIn("one place to grant access", by_component["Microsoft Entra Diagnostic Settings"]["reason"])
        self.assertIn("doesn't say which scope", by_component["Activity Log Alerts"]["reason"])
        self.assertEqual(by_component["Scheduled Query Rules"]["group"], "RETRY")
        for component, item in by_component.items():
            self.assertEqual((item["request"], item["steps"], item["role"]), ("", [], ""), component)
        shown = json.dumps(result)
        for untrusted in ("assessments/write", "sharedKeys", "listSecrets", "storageAccounts", "scanner@contoso.example"):
            self.assertNotIn(untrusted, shown)

    def test_log_analytics_queries_need_their_own_data_grant_never_reader(self):
        result = build_operator_access(payload(gaps=[
            gap("Log Analytics Aggregate Ingestion", WORKSPACE, "AuthorizationFailed", 403, denial("Microsoft.OperationalInsights/workspaces/query/read", WORKSPACE)),
            gap("Log Analytics Tables", WORKSPACE, "AuthorizationFailed", 403, denial("Microsoft.OperationalInsights/workspaces/tables/read", WORKSPACE + "/tables")),
        ]))

        by_component = {it["component"]: it for it in result["items"]}
        query = by_component["Log Analytics Aggregate Ingestion"]
        self.assertEqual((query["kind"], query["permission"], query["role"]), ("AZURE_ROLE", "Microsoft.OperationalInsights/workspaces/query/read", ""))
        self.assertIn("workspaces/tables/data/read", query["notes"][0])
        self.assertIn("Reader has no data actions", query["notes"][0])
        self.assertIn("Log Analytics Data Reader", query["request"])
        self.assertNotIn("Reader role", query["request"])
        self.assertEqual(by_component["Log Analytics Tables"]["role"], "Reader")
        self.assertNotIn("Log Analytics Reader", json.dumps(result))

    def test_reasons_and_requests_are_written_from_validated_facts_not_provider_text(self):
        client = "The client 'ops.person@contoso.example' with object id 'a0000000-0000-0000-0000-00000000000a' "
        result = build_operator_access(payload(
            gaps=[
                gap("Defender for Cloud Assessments", SUB, "AuthorizationFailed", 403, client + (
                    f"does not have authorization to perform action 'Microsoft.Security/assessments/read' over scope '{SUB}' or the scope is invalid."
                )),
                gap("Defender for Cloud Plans", SUB, "Bad code <b>", 400, "<script>alert(1)</script> Run az role assignment create --assignee me"),
                gap("Defender for Cloud Assessments", DEST, "DenyAssignmentAuthorizationFailed", 403,
                    client + "has permission to perform action 'x' on scope 'y'; however, the access is denied because of the deny assignment with name '<img src=x>' and Id 'z'."),
                tenant_gap(), skip_gap(),
            ],
            findings=[route("route-1", SUB, WORKSPACE)],
        ))

        by_key = {(it["component"], it["scope"]): it for it in result["items"]}
        role = by_key[("Defender for Cloud Assessments", SUB)]
        self.assertEqual(role["kind"], "AZURE_ROLE")
        self.assertIn("standard authorization error for Microsoft.Security/assessments/read", role["reason"])
        self.assertIn("Azure returned AuthorizationFailed (HTTP 403) for action Microsoft.Security/assessments/read", role["request"])
        plans = by_key[("Defender for Cloud Plans", SUB)]
        self.assertEqual((plans["group"], plans["error_code"], plans["http_status"]), ("UNCONFIRMED", "", 400))
        deny = by_key[("Defender for Cloud Assessments", DEST)]
        self.assertIn("the deny assignment blocks it", deny["request"])
        tenant = next(it for it in result["items"] if it["kind"] == "TENANT")
        self.assertEqual(tenant["reason"], f"Azure refused the token for this subscription: it was issued by tenant {SIGNED}, and the subscription belongs to tenant {OTHER}.")
        [consequence] = tenant["consequences"]
        self.assertIn("belongs to another tenant", consequence["reason"])
        shown = json.dumps(result)
        for untrusted in ("ops.person@contoso.example", "a0000000-0000-0000-0000-00000000000a", "<script>", "<img", "az role", "Bad code", "sts.windows.net", "was not scanned"):
            self.assertNotIn(untrusted, shown)
        self.assert_no_commands(result)

    def test_refresh_replaces_superseded_gap_event_advice_but_keeps_its_evidence(self):
        saved = {
            "event_id": "gap-risky", "origin": "SCANNER_COVERAGE_GAP", "category": "GRAPH_PERMISSION_OR_SCOPE",
            "source": "Graph Risky Users", "scope": f"/tenants/{SIGNED}", "error_code": "Forbidden", "explicit_denial": False,
            "reason": "Saved sanitized reason.", "portal_path": "Old path", "least_privilege_read": "Old read",
            "safe_next_step": "Verify IdentityRiskyUser.Read.All in the current token.",
        }
        historical = {"event_id": "activity-1", "origin": "ACTIVITY_LOG", "category": "AUTHORIZATION_DENIED", "safe_next_step": "Saved activity advice."}
        data = payload(events=[dict(saved), dict(historical)])

        enrich_customer_action_payload(data)

        event, activity = data["access_events"]
        self.assertEqual(event["portal_path"], "Microsoft Entra admin center > ID Protection > Risky users")
        self.assertNotIn("current token", event["safe_next_step"])
        self.assertIn("IdentityRiskyUser.Read.All", event["least_privilege_read"])
        for key in ("event_id", "category", "source", "scope", "error_code", "explicit_denial", "reason"):
            self.assertEqual(event[key], saved[key])
        self.assertEqual(activity, historical)


USER = "a1b2c3d4-0000-4000-8000-00000000000a"
GROUP = "b1b2c3d4-0000-4000-8000-00000000000b"
WORKLOAD = "c1b2c3d4-0000-4000-8000-00000000000c"
CLASH = "d1b2c3d4-0000-4000-8000-00000000000d"
MIXED = "e1b2c3d4-0000-4000-8000-00000000000e"
GRAPH = "https://graph.microsoft.com/v1.0/"
SIGN_INS = GRAPH + "auditLogs/signIns?%24filter=userId+eq+%27{}%27&%24top=50"
ROLE = SUB + "/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"


def review(principal_id, name, principal_type, **extra):
    return {"principal_id": principal_id, "principal_name": name, "principal_type": principal_type, **extra}


def mfa_finding(finding_id, principal_id, **data):
    return {
        "finding_id": finding_id, "control": "MFA and Conditional Access", "title": finding_id, "status": "REVIEW",
        "severity": "HIGH", "scope": f"/tenants/{SIGNED}", "resource_id": f"/tenants/{SIGNED}",
        "recommendation": "Generic action.",
        "guidance": {"concrete_result": "Generic result.", "first_action": "Generic action.",
                     "next_steps": ["Generic action."], "closure_evidence": "Generic closure."},
        "evidence": [{"kind": "OBSERVED", "summary": "Observed.", "source": "Synthetic", "collected_at": "2026-12-18T00:00:00Z",
                      "data": {"principal_id": principal_id, "principal_label": "Privileged user",
                               "matching_required_mfa_policy_ids": ["p1"], "matching_optional_mfa_policy_ids": [],
                               "unresolved_policy_ids": [], "policy_targeting": [], **data}}],
    }


class NamedReferenceTests(unittest.TestCase):
    """One typed rule names a recorded scope only from evidence about that exact object; the raw ID never changes."""

    def test_optional_name_status_is_scoped_to_the_exact_typed_read(self):
        source = {"component": "Graph User Resolution", "scope": USER, "method": "GET", "complete": False,
                  "url": GRAPH + "users/" + USER, "error": "Name unavailable."}
        for changes, expected in [
            ({}, ("SIGN_IN", 401)),
            ({"http_status": 403}, ("UNCONFIRMED", 403)),
            ({"http_status": 404}, ("NOT_FOUND", 404)),
            ({"method": "SKIP"}, ("NOT_ATTEMPTED", None)),
            ({"url": GRAPH + "users/" + OTHER}, ("UNCONFIRMED", None)),
            ({"url": GRAPH + "groups/" + USER}, ("UNCONFIRMED", None)),
            ({"component": "Graph Privileged Sign-ins"}, ("UNCONFIRMED", None)),
        ]:
            with self.subTest(changes=changes):
                data = payload(sources=[{**source, **changes}])
                data["access_reviews"] = [review(USER, "", "User", identity_http_status=401)]
                [item] = build_operator_access(data)["items"]
                self.assertEqual((item["group"], item["http_status"]), expected)
                self.assertFalse(item["request"])
        for extra in ({"tenant_id": OTHER}, {"principal_type": "Group"}):
            data = payload(sources=[source])
            data["access_reviews"] = [{**review(USER, "", "User", identity_http_status=401), **extra}]
            self.assertIsNone(build_operator_access(data)["items"][0]["http_status"])

    def test_legacy_policy_arrays_follow_only_the_scoped_policy_failure(self):
        scope = f"/tenants/{SIGNED}"
        reason = "InteractionRequired: required scopes are missing in the token."
        finding = mfa_finding("targeting", USER, matching_required_mfa_policy_ids=[])
        finding["status"] = "UNKNOWN"
        data = payload(gaps=[
            gap("Graph Conditional Access", f"/tenants/{OTHER}", "InvalidAuthenticationToken", 401, reason),
            gap("Graph Authentication Registration", scope, "InvalidAuthenticationToken", 401, "Rejected"),
        ], findings=[finding])
        enrich_customer_action_payload(data)
        self.assertNotIn("customer_policy_read_state", finding["guidance"])
        data["coverage_gaps"].append(gap("Graph Conditional Access", scope, "InvalidAuthenticationToken", 401, reason))
        enrich_customer_action_payload(data)
        self.assertEqual(data["operator_access"]["missing_permission_count"], 0)
        self.assertEqual(finding["guidance"]["customer_policy_read_state"], "UNAVAILABLE")
        self.assertIn("interactively", finding["recommendation"])
        self.assertNotIn("0 required", json.dumps(finding))
        first = json.loads(json.dumps(data))
        enrich_customer_action_payload(data)
        self.assertEqual(data, first)

    def test_partial_policy_list_keeps_observed_matches_and_independent_registration(self):
        scope = f"/tenants/{SIGNED}"
        finding = mfa_finding("partial", USER, policy_read_state="PARTIAL",
                              registration_evidence_state="OBSERVED_VALID", is_mfa_registered=False)
        data = payload(gaps=[gap("Graph Conditional Access", scope, "InvalidAuthenticationToken", 401,
                                 "Paging stopped: InteractionRequired.")], findings=[finding])
        enrich_customer_action_payload(data)
        self.assertEqual(finding["evidence"][0]["data"]["matching_required_mfa_policy_ids"], ["p1"])
        summary = finding["guidance"]["customer_missing_summary"]
        self.assertIn("Only part", summary)
        self.assertIn("not registered for MFA", summary)
        self.assertIn("interactively", finding["recommendation"])
        self.assertIn("Arrange MFA registration", finding["recommendation"])

    def test_directory_read_names_survive_without_access_reviews(self):
        obj = {"id": GROUP, "principalType": "Group", "displayName": "Platform admins", "other": "not retained"}
        lookup = {"state": "RESOLVED", "principal_type": "Group"}
        data = payload(sources=[{"component": "Graph Group Resolution", "scope": GROUP.upper(), "complete": True},
                                {"component": "Graph Group Owners", "scope": GROUP, "complete": True}])
        data["graph"] = {"objects": {GROUP: obj}, "object_lookups": {GROUP: lookup}}
        names = directory_names(data)
        self.assertEqual(names, {GROUP: {"tenant_id": SIGNED, "principal_id": GROUP,
                                         "principal_type": "Group", "principal_name": "Platform admins"}})
        for wrong in ({"id": USER}, {"tenantId": OTHER}, {"principalType": "User"}, {"displayName": GROUP}):
            data["graph"]["objects"][GROUP] = {**obj, **wrong}
            self.assertEqual(directory_names(data), {})
        del data["graph"]
        data["metadata"]["directory_names"] = names
        enrich_customer_action_payload(data)
        self.assertEqual([s["scope_display"]["name"] for s in data["sources"]], ["Platform admins"] * 2)
        names[GROUP]["tenant_id"] = OTHER
        enrich_customer_action_payload(data)
        self.assertEqual(data["sources"][0]["scope_display"]["name"], "")
        self.assertIn("No group display name", data["sources"][0]["scope_display"]["name_note"])

    def test_owner_labels_require_matching_relationship_tenant_object_and_type(self):
        record = {"subject_id": GROUP, "tenant_id": SIGNED, "state": "COMPLETE",
                  "owners": [{"type": "User", "id": USER, "display_name": "Casey"}]}
        data = payload()
        evidence = review(GROUP, "Administrators", "Group", owner_lookups={"group": record})
        data["findings"] = [{"evidence": [{"data": evidence}]}]
        self.assertEqual(principal_name(report_principals(data), USER, "User"), "Casey")
        for wrong in ({"subject_id": MIXED}, {"tenant_id": OTHER}, {"state": "DENIED"}):
            evidence["owner_lookups"]["group"] = {**record, **wrong}
            self.assertNotIn(USER, report_principals(data))

    def test_tenant_conflict_and_scoped_subscription_denial_are_not_shared(self):
        data = payload(
            gaps=[gap("Linked Subscription Visibility", DEST, "InvalidAuthenticationTokenTenant", 401, "Rejected")],
            sources=[{"component": component, "scope": DEST, "complete": False} for component in
                     ("Linked Subscription Visibility", "Another read")],
        )
        data["metadata"]["tenant_name"] = "Another name"
        enrich_customer_action_payload(data)
        self.assertNotIn(f"/tenants/{SIGNED}", data["resolved_scope_names"])
        self.assertIn("Conflicting", data["tenant_display"]["name_note"])
        self.assertIn("HTTP 401", data["sources"][0]["scope_display"]["name_note"])
        self.assertNotIn("401", data["sources"][1]["scope_display"]["name_note"])
        self.assertNotIn("Another name", json.dumps(data["operator_access"]))

    def principals(self):
        return report_principals({
            "access_reviews": [
                review(USER.upper(), "Avery Lee", "User"),
                review(GROUP, "Platform admins", "Group"),
                review(WORKLOAD, "deploy-identity", "ManagedIdentity"),
                review(CLASH, "Sam Ortiz", "User"),
                review(MIXED, "Shared label", "User"),
            ],
            "findings": [
                {"evidence": [{"data": review(CLASH, "Sam Ortega", "User")}]},
                {"evidence": [{"data": review(MIXED, "Shared label", "Group")}]},
                {"evidence": [{"data": review("f1b2c3d4-0000-4000-8000-00000000000f", "Guess", "User", name_resolution="unresolved")}]},
            ],
        })

    def test_directory_reads_are_named_only_from_the_same_object_and_type_family(self):
        principals = self.principals()
        self.assertEqual(principals[USER], {"name": "Avery Lee", "family": "user"})
        self.assertEqual(principals[CLASH], {"name": "", "family": "user"})
        self.assertEqual(principals[MIXED], {"name": "", "family": ""})
        self.assertNotIn("f1b2c3d4-0000-4000-8000-00000000000f", principals)

        def shown(component, scope, *urls):
            return describe_reference(component, scope, urls, {}, principals)

        self.assertEqual(shown("Graph Privileged Sign-ins", USER, SIGN_INS.format(USER)),
                         {"type": "User", "id": USER, "id_label": "Object ID", "name": "Avery Lee"})
        self.assertEqual(shown("Graph User Resolution", USER.upper())["name"], "Avery Lee")
        self.assertEqual(shown("Graph User Resolution", USER.upper())["id"], USER.upper())
        self.assertEqual(shown("Graph Service Principal Resolution", WORKLOAD)[("type")], "Service principal")
        self.assertEqual(shown("Graph Service Principal Resolution", WORKLOAD)["name"], "deploy-identity")
        # A group read of a user's object ID, a URL that disagrees with the component, conflicting names and an
        # application client ID that happens to equal an object ID all keep only the ID.
        self.assertEqual((shown("Graph Group Owners", USER)["type"], shown("Graph Group Owners", USER)["name"]), ("Group", ""))
        self.assertEqual(shown("Graph User Resolution", USER, GRAPH + "groups/" + USER)["type"], "Directory object")
        self.assertEqual(shown("Graph User Resolution", USER, GRAPH + "groups/" + USER)["name"], "")
        self.assertEqual(shown("Graph User Resolution", CLASH)["name"], "")
        self.assertEqual(shown("Graph User Resolution", MIXED)["name"], "")
        self.assertEqual(shown("Graph Application Owners", USER, GRAPH + f"applications(appId='{USER}')/owners"),
                         {"type": "Application", "id": USER, "id_label": "Application (client) ID", "name": ""})
        self.assertEqual(shown("Graph User Resolution", "f1b2c3d4-0000-4000-8000-00000000000f")["name"], "")
        # A request URL that reads a different object is a contradiction, never the scope's own name.
        self.assertEqual(shown("Graph User Resolution", USER, GRAPH + "users/" + CLASH)["type"], "Directory object")
        self.assertEqual(shown("Graph Privileged Sign-ins", USER, SIGN_INS.format(GROUP))["name"], "")
        # A record that names another directory tenant never names an object in the scan's tenant.
        foreign = report_principals({
            "metadata": {"tenant_id": SIGNED},
            "access_reviews": [review(GROUP, "Guest group", "Group", tenant_id=OTHER), review(USER, "Avery Lee", "User", tenantId=SIGNED)],
        })
        self.assertNotIn(GROUP, foreign)
        self.assertEqual(foreign[USER]["name"], "Avery Lee")
        self.assertEqual((principal_name(principals, USER, "User"), principal_name(principals, USER, "Group")), ("Avery Lee", ""))
        self.assertEqual(principal_name(principals, WORKLOAD, "ServicePrincipal"), "deploy-identity")

    def test_typed_paths_keep_tenant_root_group_definitions_and_foreign_subscriptions_apart(self):
        tenant, sub = SIGNED, SUB[15:]
        root = f"/providers/Microsoft.Management/managementGroups/{tenant}"
        other_role = SUB + "/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c"
        moved_role = DEST + "/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"
        root_role = "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
        policy = root + "/providers/Microsoft.Authorization/policyDefinitions/deny-public"
        below_group = SUB + "/resourceGroups/rg/providers/Microsoft.Authorization/policyDefinitions/local"
        names = scope_names({
            "metadata": {"tenant_id": tenant, "tenant_name": "Contoso"},
            "management_groups": [{"id": root, "name": tenant, "properties": {"displayName": "Tenant Root Group", "tenantId": tenant}}],
            "subscriptions": [{"subscriptionId": sub, "displayName": "Research", "tenantId": tenant},
                              {"subscriptionId": DEST[15:], "displayName": "Partner", "tenantId": OTHER}],
            "role_definitions": {ROLE.lower(): {"id": ROLE, "properties": {"roleName": "Reader"}},
                                 other_role.lower(): {"id": ROLE, "properties": {"roleName": "Not this one"}},
                                 # The same role GUID read at two different subscriptions is not the same path...
                                 moved_role.lower(): {"id": ROLE, "properties": {"roleName": "Moved"}},
                                 # ...but a tenant-root built-in role read through a subscription is.
                                 root_role.lower(): {"id": SUB + root_role, "properties": {"roleName": "Owner"}}},
            "policy": {"definitions": {policy.lower(): {"id": policy, "properties": {"displayName": "Deny public network access"}},
                                       below_group.lower(): {"id": below_group, "properties": {"displayName": "Local"}}}},
        })

        self.assertNotIn(moved_role.lower(), names)
        self.assertEqual(names[root_role.lower()], "Owner")
        self.assertEqual(describe_reference("Tenant", f"/tenants/{tenant}", (), names)["name"], "Contoso")
        self.assertEqual(describe_reference("Management Groups", root, (), names),
                         {"type": "Management group", "id": tenant, "id_label": "Management group ID", "name": "Tenant Root Group"})
        self.assertEqual(describe_reference("RBAC Role Definitions", ROLE.upper(), (), names),
                         {"type": "Role definition", "id": ROLE.upper(), "id_label": "Role definition ID", "name": "Reader"})
        self.assertEqual(describe_reference("RBAC Role Definitions", other_role, (), names)["name"], "")
        self.assertEqual(describe_reference("Azure Policy Definitions", policy, (), names)["name"], "Deny public network access")
        self.assertNotIn(below_group.lower(), names)
        foreign = describe_reference("Linked Subscription Visibility", DEST[15:], (), names)
        self.assertEqual((foreign["type"], foreign["name"]), ("Subscription", ""))

        # An older report kept definition names only beside its assignments and policy traces; a definition
        # named two ways, or whose role definition wasn't readable, keeps its ID.
        older = report_scope_names({
            "metadata": {"scope_names": {SUB: "Research"}},
            "access_reviews": [{"assignments": [
                {"role_definition_id": ROLE, "role_name": "Reader"},
                {"role_definition_id": other_role, "role_name": "Contributor"},
                {"role_definition_id": other_role, "role_name": "Contributor (custom)"},
                {"role_definition_id": SUB + "/providers/Microsoft.Authorization/roleDefinitions/x", "role_name": "Guess",
                 "role_definition_state": "UNREADABLE"},
            ]}],
            "policy_decisions": [{"traces": [{"definition_id": policy, "definition_display_name": "Deny public network access"},
                                             {"definition_id": SUB, "definition_display_name": "Not a definition"}]}],
        })
        self.assertEqual(older, {SUB: "Research", ROLE.lower(): "Reader", policy.lower(): "Deny public network access"})

        # A saved name always wins; subscriptions and inventory in the scan's tenant fill paths with none saved.
        account = SUB + "/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/acct"
        project = account + "/projects/proj"
        foreign_account = DEST + "/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/elsewhere"
        filled = report_scope_names({
            "metadata": {"tenant_id": SIGNED, "scope_names": {account.lower(): "Saved display name"}},
            "subscriptions": [{"subscriptionId": SUB[15:], "displayName": "Research", "tenantId": SIGNED},
                              {"subscriptionId": DEST[15:], "displayName": "Partner", "tenantId": OTHER}],
            "inventory": [{"id": account, "name": "acct-inventory"}, {"id": project, "name": "acct/proj"},
                          {"id": foreign_account, "name": "elsewhere-name"}],
        })
        self.assertEqual(filled, {account.lower(): "Saved display name", project.lower(): "acct/proj", SUB: "Research"})

    def test_enriched_reads_carry_typed_names_and_sign_in_reads_reach_only_their_mfa_finding(self):
        second = "a2b2c3d4-0000-4000-8000-00000000000a"
        third = "a6b2c3d4-0000-4000-8000-00000000000a"
        fourth = "a7b2c3d4-0000-4000-8000-00000000000a"
        data = payload(
            gaps=[gap("Graph Privileged Sign-ins", USER, "TooManyRequests", 429, "Throttled."),
                  gap("Graph Privileged Sign-ins", second, "TooManyRequests", 429, "Throttled."),
                  gap("Graph Privileged Sign-ins", third, "TooManyRequests", 429, "Throttled."),
                  gap("Graph Privileged Sign-ins", fourth, "TooManyRequests", 429, "Throttled.")],
            sources=[
                {"component": "Graph Privileged Sign-ins", "scope": USER, "method": "GET", "url": SIGN_INS.format(USER),
                 "complete": False, "error": "Throttled.", "item_count": 3},
                # The read stopped on its first page: none of this user's sign-ins were kept.
                {"component": "Graph Privileged Sign-ins", "scope": second, "method": "GET", "url": SIGN_INS.format(second),
                 "complete": False, "error": "Throttled.", "item_count": 0},
                # Recorded for one user, but its request read another: never this user's evidence.
                {"component": "Graph Privileged Sign-ins", "scope": third, "method": "GET", "url": SIGN_INS.format(USER),
                 "complete": False, "error": "Throttled."},
                {"component": "RBAC Role Definitions", "scope": ROLE, "method": "GET", "url": "https://management.azure.com" + ROLE, "complete": True},
                {"component": "Graph Application Owners", "scope": USER, "method": "GET",
                 "url": GRAPH + f"applications(appId='{USER}')/owners", "complete": True},
            ],
            findings=[
                mfa_finding("mfa-user", USER, principal_type="User", sign_in_evidence_state="PARTIAL",
                            registration_evidence_state="OBSERVED_VALID", is_mfa_registered=True, is_mfa_capable=True),
                # A separate registration-only finding for the same user never used the sign-in read.
                {**mfa_finding("registration-user", USER, principal_type="User", registration_evidence_state="UNAVAILABLE"),
                 "title": "Authentication registration evidence is unknown"},
                mfa_finding("mfa-unread", second, principal_type="User", sign_in_evidence_state="PARTIAL"),
                mfa_finding("mfa-contradicted", third, principal_type="User", sign_in_evidence_state="UNAVAILABLE"),
                mfa_finding("mfa-uncounted", fourth, principal_type="User", sign_in_evidence_state="PARTIAL"),
                mfa_finding("mfa-other", GROUP.replace("b1", "b2")),
            ],
        )
        for finding in data["findings"][1:2]:
            for evidence in finding["evidence"]:
                for key in ("matching_required_mfa_policy_ids", "matching_optional_mfa_policy_ids", "unresolved_policy_ids", "policy_targeting"):
                    evidence["data"].pop(key)
        data["access_reviews"] = [
            review(USER, "Avery Lee", "User", assignments=[
                {"assignment_id": SUB + "/providers/Microsoft.Authorization/roleAssignments/1", "role_definition_id": ROLE, "role_name": "Reader"}]),
            review(second, "Blake Kim", "User"), review(third, "Casey Fox", "User"), review(fourth, "Drew Park", "User"),
        ]
        data["access_events"] = [{"origin": "SCANNER_COVERAGE_GAP", "category": "GRAPH_PERMISSION_OR_SCOPE",
                                  "source": "Graph Privileged Sign-ins", "scope": USER, "reason": "Saved."}]

        enrich_customer_action_payload(data)
        first = json.loads(json.dumps(data))
        enrich_customer_action_payload(data)
        self.assertEqual(data, first)

        items = {it["scope_id"]: it for it in data["operator_access"]["items"]}
        item = items[USER]
        self.assertEqual((item["group"], item["scope_type"], item["scope_name"], item["scope_id"], item["scope_id_label"]),
                         ("RETRY", "User", "Avery Lee", USER, "Object ID"))
        self.assertEqual(item["finding_ids"], ["mfa-user"])
        self.assertEqual(items[second]["finding_ids"], ["mfa-unread"])
        self.assertEqual((items[third]["scope_type"], items[third]["scope_name"], items[third]["finding_ids"]), ("Directory object", "", []))
        self.assertEqual(data["coverage_gaps"][0]["scope"], USER)
        self.assertEqual(data["coverage_gaps"][0]["scope_display"]["name"], "Avery Lee")
        by_component = {s["component"]: s for s in data["sources"]}
        self.assertEqual(by_component["RBAC Role Definitions"]["scope_display"]["name"], "Reader")
        self.assertEqual(by_component["Graph Application Owners"]["scope_display"]["name"], "")
        self.assertEqual(data["access_events"][0]["scope_display"]["type"], "User")
        self.assertEqual(data["resolved_scope_names"][ROLE.lower()], "Reader")

        by_id = {f["finding_id"]: f for f in data["findings"]}
        note = by_id["mfa-user"]["guidance"]["customer_sign_in_read"]
        self.assertEqual(note["group"], "RETRY")
        # Retained rows mean the read was partly done, never "not read".
        self.assertIn("Recent sign-ins for Avery Lee were only partly read: the service throttled it (HTTP 429); "
                      "3 sign-in record(s) were kept before it stopped", note["missing"])
        self.assertNotIn("weren't read", note["missing"])
        self.assertIn("no permission change is indicated", note["action"])
        # The MFA action already says registration was observed, so the sign-in note doesn't repeat it.
        self.assertIn("registration", by_id["mfa-user"]["guidance"]["first_action"].lower())
        self.assertNotIn("registration", note["action"].lower())
        self.assertEqual(by_id["mfa-user"]["guidance"]["first_action"].count(note["action"]), 1)
        self.assertEqual(by_id["mfa-user"]["recommendation"], by_id["mfa-user"]["guidance"]["first_action"])
        self.assertIn("Recent sign-ins for Blake Kim weren't read: the service throttled it (HTTP 429); no sign-in records were kept",
                      by_id["mfa-unread"]["guidance"]["customer_sign_in_read"]["missing"])
        self.assertIn("Recent sign-ins for Drew Park weren't fully read: the service throttled it (HTTP 429).",
                      by_id["mfa-uncounted"]["guidance"]["customer_sign_in_read"]["missing"])
        self.assertEqual(by_id["mfa-contradicted"]["guidance"]["customer_sign_in_read"]["group"], "")
        for finding_id in ("registration-user", "mfa-other"):
            self.assertNotIn("customer_sign_in_read", by_id[finding_id]["guidance"])
        self.assertEqual(data["operator_access"]["missing_permission_count"], 0)

    def test_coverage_summary_lists_each_record_once_and_a_route_consequence_is_not_a_permission(self):
        coverage = {
            "finding_id": "coverage", "control": "Coverage", "title": "Scan coverage", "status": "UNKNOWN", "severity": "HIGH",
            "scope": f"/tenants/{SIGNED}", "resource_id": f"/tenants/{SIGNED}", "recommendation": "Generic action.",
            "guidance": {"concrete_result": "r", "first_action": "Generic action.", "next_steps": ["Generic action."], "closure_evidence": "c"},
            "evidence": [{"kind": "OBSERVED", "summary": "s", "source": "Synthetic", "collected_at": "2026-12-18T00:00:00Z",
                          "data": {"gap_count": 4}}],
        }
        second = "a2b2c3d4-0000-4000-8000-00000000000a"
        routed = route("route-1", SUB, WORKSPACE)
        routed.update(title="Diagnostic route ingestion: Research", status="UNKNOWN", severity="HIGH", scope=SUB, recommendation="r")
        routed["guidance"].update(concrete_result="r", first_action="r", next_steps=["r"], closure_evidence="c")
        data = payload(
            gaps=[tenant_gap(), skip_gap(), gap("Graph Privileged Sign-ins", USER, "TooManyRequests", 429, "Throttled."),
                  gap("Graph Privileged Sign-ins", second, "TooManyRequests", 429, "Throttled.")],
            findings=[routed, coverage],
            events=[{"origin": "SCANNER_COVERAGE_GAP", "category": category, "source": row["component"],
                     "scope": row["scope"], "error_code": row["error_code"]}
                    for row, category in [(tenant_gap(), "AUTHENTICATION_REQUIRED"),
                                          (skip_gap(), "LINKED_DESTINATION_UNVERIFIED"),
                                          (skip_gap(SPARE), "LINKED_DESTINATION_UNVERIFIED")]],
        )
        data["access_reviews"] = [review(USER, "Avery Lee", "User"), review(second, "Blake Kim", "User")]

        enrich_customer_action_payload(data)

        result = data["findings"][-1]
        missing = [(line["text"], line.get("id")) for line in result["decision"]["missing"]]
        self.assertEqual(len(missing), 4)
        self.assertIn(("User Avery Lee \u00b7 Incomplete reads to retry (HTTP 429)", USER), missing)
        self.assertIn(("User Blake Kim \u00b7 Incomplete reads to retry (HTTP 429)", second), missing)
        self.assertIn(("Subscription \u00b7 Sign-in and tenant (HTTP 401): the subscription belongs to another tenant", DEST[15:]), missing)
        tenant, route_event, unrelated = data["access_events"]
        self.assertEqual(tenant["category"], "TENANT_MISMATCH")
        self.assertIn("destination tenant", tenant["safe_next_step"])
        self.assertEqual(route_event["category"], "TENANT_ROUTE_UNVERIFIED")
        self.assertIn("verify delivery", route_event["safe_next_step"])
        self.assertEqual(unrelated["category"], "LINKED_DESTINATION_UNVERIFIED")
        consequence = next(text for text, _ in missing if text.startswith("Subscription Research"))
        self.assertIn("Not checked because of the Linked Subscription Visibility item", consequence)
        self.assertIn("same cause, not a separate permission", consequence)
        action = result["guidance"]["first_action"]
        self.assertIn("Review the 4 linked coverage record(s) under Missing permissions: they are 3 read(s) there", action)
        self.assertIn("plus 1 record(s) that follow from one of those items", action)
        self.assertEqual(data["operator_access"]["missing_permission_count"], 0)


if __name__ == "__main__":
    unittest.main()
