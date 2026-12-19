import json
import unittest

from aixsec.assessment.guidance import enrich_customer_action_payload
from aixsec.assessment.operator_access import build_operator_access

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

    def test_wrong_tenant_subscription_carries_its_exact_routes_to_the_destination_operator(self):
        result = build_operator_access(payload(
            gaps=[tenant_gap(), skip_gap(), skip_gap(SPARE),
                  gap("Defender for Cloud Assessments", DEST, "AuthorizationFailed", 403, "Authorization failed.")],
            findings=[route("route-1", SUB, WORKSPACE)],
        ))

        tenant = next(it for it in result["items"] if it["kind"] == "TENANT")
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
        self.assertEqual((found["group"], found["scope_type"], found["scope_id"]), ("NOT_FOUND", "Object", principal))
        self.assertEqual((found["permission"], found["request"], found["steps"], found["confirm"], found["approver"], found["prerequisites"]), ("", "", [], "", "", []))
        self.assertIn("in the signed-in tenant", found["reason"])
        self.assertNotIn("did not attempt", found["reason"])
        self.assertIn("Nothing to request, retry or sign in again for", found["safe_next_step"])
        self.assertNotIn("az login", json.dumps(found))
        self.assertEqual(by_component["Graph User Resolution"]["group"], "UNCONFIRMED")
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
        self.assertEqual((sign_ins["permission"], sign_ins["scope_type"]), ("AuditLog.Read.All", "Object"))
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
            ],
            sources=[{"component": "AI Resource Inventory", "scope": both, "method": "POST", "url": arg, "complete": False, "error": "denied"}],
            names={SUB: "Research", SPARE: "Production", f"/tenants/{SIGNED}": "Contoso"},
        ))

        self.assertEqual(result["missing_permission_count"], 0)
        by_component = {it["component"]: it for it in result["items"]}
        inventory = by_component["AI Resource Inventory"]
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


if __name__ == "__main__":
    unittest.main()
