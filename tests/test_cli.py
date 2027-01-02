import contextlib
import csv
import inspect
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from aixsec.cli import _open_report, _should_auto_open_report, build_parser, main
from aixsec.collection.applications import APP_PROJECTION, CONNECTOR_QUERY, ENVIRONMENT_PROJECTION
from aixsec.collection.azure import (
    DEPENDENCY_QUERY, INVENTORY_QUERY, MANAGED_IDENTITY_QUERY, RESOURCE_GROUP_QUERY, LiveAzureCollector,
)
from aixsec.collection.transport import AzureHttpClient, AzureRequestError, CloudProfile, PagedResult
from aixsec.progress import ProgressReporter
from aixsec.scanner import run_live_scan


TENANT_ID = "00000000-0000-0000-0000-000000000001"


class _FakeCli:
    def run_json(self, arguments):
        if arguments == ["account", "show"]:
            return {"tenantId": TENANT_ID, "tenantDisplayName": "Example directory"}
        if arguments == ["account", "list", "--all"]:
            return [
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "name": "First",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "name": "Second",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
                {
                    "id": "33333333-3333-3333-3333-333333333333",
                    "name": "Disabled",
                    "state": "Disabled",
                    "tenantId": TENANT_ID,
                },
            ]
        raise AssertionError(f"Unexpected Azure CLI call: {arguments}")

    def active_cloud(self):
        return CloudProfile(
            name="AzureCloud",
            resource_manager="https://management.azure.com",
            graph_endpoint="https://graph.microsoft.com",
            graph_resource="https://graph.microsoft.com",
            log_analytics_endpoint="https://api.loganalytics.io",
            log_analytics_resource="https://api.loganalytics.io",
        )


class _SubscriptionOnlyCollector(LiveAzureCollector):
    def _paged(self, component, scope, url, **kwargs):
        if component != "ARM Subscription Visibility":
            raise AssertionError(f"Unexpected paged Azure call: {component}")
        return PagedResult(
            items=[
                {
                    "subscriptionId": "11111111-1111-1111-1111-111111111111",
                    "displayName": "First",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
                {
                    "subscriptionId": "22222222-2222-2222-2222-222222222222",
                    "displayName": "Second",
                    "state": "Enabled",
                    "tenantId": TENANT_ID,
                },
            ],
            pages=1,
            complete=True,
        )

    def _collect_management_groups(self):
        return None

    def _collect_inventory(self, subscription_ids, *, merge=False):
        self.observed_subscription_ids = list(subscription_ids)

    def _collect_linked_route_diagnostics(self, subscription_ids):
        return None

    def _collect_rbac(self):
        return None

    def _collect_foundry_observability(self, subscription_ids):
        return None

    def _collect_entra_diagnostics(self):
        return None

    def _collect_pim(self):
        return None

    def _collect_policy(self):
        return None

    def _collect_cost_monitor_defender(self):
        return None

    def _collect_sentinel(self):
        return None

    def _collect_ai_details(self):
        return None


class _OfflineEstate(_FakeCli):
    """Only the CLI account/token provider and HTTP wire are simulated."""
    first, second = [row["id"] for row in _FakeCli().run_json(["account", "list", "--all"])[:2]]
    scope = f"/subscriptions/{first}"
    rg = scope + "/resourceGroups/observed"
    mg = "/providers/Microsoft.Management/managementGroups/example"
    base = rg + "/providers/"
    account = base + "Microsoft.CognitiveServices/accounts/studio"
    project = account + "/projects/vision"
    ml = base + "Microsoft.MachineLearningServices/workspaces/lab"
    vault = base + "Microsoft.KeyVault/vaults/bound"
    gateway = base + "Microsoft.ApiManagement/service/gateway"
    workspace = f"/subscriptions/{second}/resourceGroups/central/providers/Microsoft.OperationalInsights/workspaces/logs"
    role = scope + "/providers/Microsoft.Authorization/roleDefinitions/owner"
    user = "aaaaaaaa-1111-4000-8000-000000000001"
    group = "aaaaaaaa-1111-4000-8000-000000000002"
    member = "aaaaaaaa-1111-4000-8000-000000000003"
    principal = "aaaaaaaa-1111-4000-8000-000000000004"

    def __init__(self, mode):
        self.mode = mode
        self.paths = []
        self.batches = []
        self.queries = []

    def run_json(self, arguments):
        if arguments[:2] == ["account", "get-access-token"]:
            return {"accessToken": "test-only", "expires_on": 4102444800}
        return super().run_json(arguments)

    def open(self, request, timeout):
        path = urlsplit(request.full_url).path
        self.paths.append(path)
        if request.get_method() == "POST":
            body = json.loads(request.data)
            self.queries.append(body["query"])
            if path.endswith("/query"):
                payload = {"tables": [{"columns": [{"name": "Count", "type": "long"}], "rows": []}]}
            else:
                assert path.endswith("/Microsoft.ResourceGraph/resources")
                payload = self.resource_graph(body)
        else:
            assert request.get_method() == "GET"
            payload = self.get(path)
        return io.BytesIO(json.dumps(payload).encode())

    def resource_graph(self, body):
        query, ids = body["query"], body["subscriptions"]
        if query == RESOURCE_GROUP_QUERY:
            if self.mode == "degraded":
                raise AzureRequestError("Unavailable groups", status=403, code="AuthorizationFailed")
            return {"data": [{"id": self.rg, "subscriptionId": self.first}] if self.first in ids else []}
        if query == DEPENDENCY_QUERY:
            if self.mode == "degraded":
                raise AzureRequestError("Dependencies denied", status=403, code="AuthorizationFailed")
            return {"data": [
                {"id": self.vault, "type": "Microsoft.KeyVault/vaults", "subscriptionId": self.first},
                {"id": self.workspace, "type": "Microsoft.OperationalInsights/workspaces",
                 "subscriptionId": self.second, "properties": {"customerId": TENANT_ID}},
            ]}
        if query != INVENTORY_QUERY:
            if "SecurityResources" in query:
                return {"data": [{"id": self.account + "/providers/Microsoft.Security/assessments/example",
                                  "properties": {"status": {"code": "Unhealthy"},
                                                 "resourceDetails": {"id": self.account}}}]}
            return {"data": []}
        self.batches.append(ids)
        if self.mode in {"recovered", "persistent", "partial"} and len(ids) > 1:
            if self.mode == "partial" and "$skipToken" not in body["options"]:
                return {"data": [self.resource(self.ml)], "$skipToken": "page-2"}
            raise TimeoutError()
        if self.first not in ids:
            return {"data": []}
        if self.mode == "persistent":
            raise ConnectionResetError()
        if self.mode == "partial":
            if "$skipToken" in body["options"]:
                raise TimeoutError()
            return {"data": [self.resource(self.account, kind="AIServices")], "$skipToken": "second"}
        return {"data": [
            self.resource(self.account, kind="AIServices"),
            self.resource(self.ml, properties={"keyVault": self.vault}),
            self.resource(self.gateway),
            self.resource(self.base + "Microsoft.Compute/virtualMachineScaleSets/accelerated",
                          sku={"name": "Standard_NC6"}),
            self.resource(self.base + "Microsoft.ContainerService/managedClusters/cluster"),
        ]}

    def resource(self, rid, **fields):
        kind, name = rid.split("/providers/")[1].rsplit("/", 1)
        return {"id": rid, "name": name, "type": kind, "subscriptionId": self.first,
                "resourceGroup": "observed", "properties": {}, **fields}

    def get(self, path):
        if self.mode == "reauth":
            if path.endswith(("/conditionalAccess/policies", "/identityProtection/riskyUsers", "/auditLogs/signIns")):
                raise AzureRequestError("TokenCreatedWithOutdatedPolicies: not-for-export",
                                        status=401, code="InvalidAuthenticationToken")
            if path.endswith(("/userRegistrationDetails", "/" + self.user, "/" + self.principal)):
                raise AzureRequestError("not-for-export", status=401, code="InvalidAuthenticationToken")
        if path == "/subscriptions":
            return {"value": [{"subscriptionId": sid, "state": "Enabled", "tenantId": TENANT_ID,
                               "displayName": label} for sid, label in [(self.first, "Apps"), (self.second, "Ops")]]}
        if path.endswith("/managementGroups"):
            return {"value": [{"id": self.mg, "name": "example"}]}
        if path.endswith("/roleAssignments") and path.startswith(self.scope + "/providers/"):
            return {"value": [{"id": path + "/workload", "properties": {
                "scope": self.scope, "roleDefinitionId": self.role,
                "principalId": self.principal, "principalType": "ServicePrincipal",
            }}]}
        if path == self.role:
            return {"id": path, "properties": {"roleName": "Workload administrator", "permissions": [{
                "actions": ["*"], "dataActions": ["Microsoft.CognitiveServices/accounts/*"],
            }]}}
        if path == self.project + "/providers/Microsoft.Authorization/roleEligibilityScheduleInstances":
            return {"value": [{"id": path + "/" + pid, "properties": {
                "principalId": pid, "principalType": kind, "roleDefinitionId": self.role,
                "status": "Provisioned", "scope": self.project,
            }} for pid, kind in [(self.user, "User"), (self.group, "Group")]]}
        if path.endswith("/transitiveMembers/microsoft.graph.user"):
            return {"value": [{"id": self.member}]}
        if path.endswith("/identityProtection/riskyUsers"):
            return {"value": [{"id": self.user, "riskState": "confirmedCompromised", "riskLevel": "high"}]}
        if path.endswith("/conditionalAccess/policies"):
            return {"value": [{"id": "conditional-risk", "state": "enabled",
                               "conditions": {"users": {"includeUsers": ["All"]}, "userRiskLevels": ["high"]},
                               "grantControls": {"operator": "AND", "builtInControls": ["mfa", "passwordChange"]}}]}
        if path.endswith("/userRegistrationDetails"):
            return {"value": [{"id": pid, "isMfaRegistered": True, "isMfaCapable": True,
                               "methodsRegistered": ["microsoftAuthenticatorPush"]} for pid in (self.user, self.member)]}
        if path.startswith(("/v1.0/users/", "/v1.0/groups/", "/v1.0/servicePrincipals/")) and path.count("/") == 3:
            return {"id": path.split("/")[-1], "displayName": "Example"}
        if self.mode == "degraded" and path in {self.account + "/deployments", self.account + "/raiPolicies"}:
            raise AzureRequestError("Unavailable model metadata", status=403, code="AuthorizationFailed")
        if path == self.account + "/projects" or path == self.account + "/deployments":
            return {"value": [{"id": path + "/vision", "properties": {"model": {"name": "vision"}}}]}
        if path.lower() == self.workspace.lower():
            return {"id": self.workspace, "properties": {"customerId": TENANT_ID}}
        if path in {self.vault, self.ml, self.account}:
            return {"id": path, "properties": {"publicNetworkAccess": "Enabled", "disableLocalAuth": False,
                                                "networkAcls": {"defaultAction": "Allow", "ipRules": []}}}
        if path == self.account + "/providers/Microsoft.Insights/diagnosticSettings":
            return {"value": [{"id": path + "/central", "properties": {
                "workspaceId": self.workspace, "logs": [{"category": "Audit", "enabled": True}],
            }}]}
        if path.endswith("/diagnosticSettingsCategories"):
            return {"value": [{"name": "Audit", "properties": {"categoryType": "Logs"}}]}
        if path.endswith("/onboardingStates"):
            if self.mode == "degraded":
                raise AzureRequestError("Onboarding denied", status=403, code="AuthorizationFailed")
            return {"value": [{"name": "default"}]}
        if path.endswith("/tables"):
            return {"value": [{"name": table, "properties": {"plan": "Analytics", "retentionInDays": 30}}
                              for table in ["AzureDiagnostics", "SentinelHealth"]]}
        if path.endswith("/dataConnectors"):
            return {"value": [{"name": "connector", "kind": "AzureActiveDirectory"}]}
        if path.endswith("/alertRules"):
            return {"value": [{"name": "monitor", "id": path + "/monitor", "kind": "Scheduled",
                               "properties": {"displayName": "Monitor", "enabled": True}}]}
        if path.endswith("/budgets") and self.mode == "degraded":
            raise AzureRequestError("Budget denied", status=403, code="AuthorizationFailed")
        if path.endswith("/Microsoft.CostManagement/alerts"):
            return {"value": [{"id": path + "/cost", "properties": {"status": "Active"}}]}
        if path == self.scope + "/providers/Microsoft.Insights/metricAlerts":
            return {"value": [{"id": self.base + "Microsoft.Insights/metricAlerts/usage", "properties": {
                "scopes": [self.account], "enabled": True, "criteria": {"allOf": [{"metricName": "TokenTransaction"}]},
                "actions": [{"webHookProperties": {"internal": "not-for-export"}}],
            }}]}
        if path.endswith("/pricings"):
            return {"value": [{"id": path + "/" + name, "name": name, "properties": {"pricingTier": "Standard"}}
                              for name in ("CloudPosture", "AI")]}
        if "/policyDefinitions/" in path:
            return {"id": path, "properties": {"policyRule": {"then": {"effect": "Audit"}}}}
        return {"value": []}


class _HostedEstate(_OfflineEstate):
    web = _OfflineEstate.base + "Microsoft.Web/sites/portal"
    function = _OfflineEstate.base + "Microsoft.Web/sites/process"
    slot = function + "/slots/blue"
    worker = _OfflineEstate.base + "Microsoft.App/containerApps/worker"
    environment = _OfflineEstate.base + "Microsoft.App/managedEnvironments/internal"
    identity = _OfflineEstate.base + "Microsoft.ManagedIdentity/userAssignedIdentities/shared"
    system = "aaaaaaaa-1111-4000-8000-000000000005"
    assigned = "aaaaaaaa-1111-4000-8000-000000000006"

    def resource_graph(self, body):
        query = body["query"]
        if query == MANAGED_IDENTITY_QUERY:
            return {"data": [
                {"id": self.function, "systemPrincipal": self.system},
                {"id": self.worker, "assigned": {self.identity.upper(): {}}},
                {"id": self.identity, "managedPrincipal": self.assigned},
                {"id": self.web + "-unrelated", "systemPrincipal": self.principal},
            ]}
        if query == CONNECTOR_QUERY:
            if self.mode == "blocked-connectors":
                raise AzureRequestError("not-for-export", status=403, code="AuthorizationFailed")
            return {"data": [
                {"id": rid + "/providers/Microsoft.ServiceLinker/linkers/test", "targetId": target,
                 "authType": "systemAssignedIdentity", "authInfo": {"value": "not-for-export"}}
                for rid, target in [(self.web, self.account.upper()), (self.slot, self.account),
                                    (self.web + "-unrelated", self.account + "-other")]
            ]}
        if query.endswith(APP_PROJECTION):
            assert body["subscriptions"] == [self.first]
            assert "-unrelated" not in query
            if self.mode == "denied":
                raise AzureRequestError("not-for-export", status=403, code="AuthorizationFailed")
            if self.mode == "empty":
                return {"data": []}
            apps = [
                {"id": self.web, "type": "Microsoft.Web/sites", "access": "Enabled", "httpsOnly": False,
                 "defaultHost": "portal.azurewebsites.net", "appSettings": "not-for-export"},
                {"id": self.slot, "type": "Microsoft.Web/sites/slots", "kind": "functionapp,linux",
                 "accessPresent": True, "accessNull": True, "privateEndpoints": 1, "httpsOnly": True},
                {"id": self.function, "type": "Microsoft.Web/sites", "kind": "functionapp", "httpsOnly": True},
                {"id": self.worker, "type": "Microsoft.App/containerApps", "environmentId": self.environment,
                 "external": True, "transport": "auto", "allowInsecure": False, "env": "not-for-export"},
            ]
            if self.mode == "limited":
                if "$skipToken" in body["options"]:
                    raise AzureRequestError("not-for-export", status=403, code="AuthorizationFailed")
                return {"data": apps[:1], "$skipToken": "next"}
            return {"data": [app for app in apps if app["id"].lower() in query]}
        if query.endswith(ENVIRONMENT_PROJECTION):
            return {"data": [{"id": self.environment, "type": "Microsoft.App/managedEnvironments",
                              "internal": True, "access": "Disabled"}]}
        return super().resource_graph(body)

    def get(self, path):
        if path == self.account + "/providers/Microsoft.Authorization/roleAssignments":
            return {"value": [{"id": path + "/" + pid, "properties": {
                "scope": self.account, "roleDefinitionId": self.role,
                "principalId": pid, "principalType": "ServicePrincipal",
            }} for pid in (self.system, self.assigned)]}
        if path == self.gateway + "/apis":
            return {"value": [{"id": path + "/client",
                               "properties": {"serviceUrl": "https://portal.azurewebsites.net/not-for-export"}}]}
        return super().get(path)


class DefaultRunTests(unittest.TestCase):
    def scan(self, mode, estate_class=_OfflineEstate):
        estate = estate_class(mode)

        def transport(*args, **kwargs):
            return AzureHttpClient(*args, **kwargs, opener=estate.open, sleep=lambda _: None)

        with tempfile.TemporaryDirectory() as output, patch("aixsec.collection.azure.AzCli", return_value=estate), \
                patch("aixsec.collection.azure.AzureHttpClient", side_effect=transport), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(["--output", output, "--no-open"]))
            with zipfile.ZipFile(Path(output) / "aixsec-report-bundle.zip") as bundle:
                payload = bundle.read("report.json")
                self.assertEqual(payload, (Path(output) / "report.json").read_bytes())
                self.assertNotIn(b"not-for-export", payload)
                if isinstance(estate, _HostedEstate):
                    for name in ("index.html", "classic.html", "findings.csv", "inventory.csv", "blocked-access.csv"):
                        self.assertNotIn(b"not-for-export", bundle.read(name), name)
                    if mode == "complete":
                        for name in ("index.html", "classic.html", "findings.csv", "inventory.csv"):
                            self.assertIn(b"Managed identity RBAC context", bundle.read(name), name)
                            self.assertIn(b"HTTPS Only disabled", bundle.read(name), name)
                if mode == "reauth":
                    rows = csv.DictReader(io.StringIO(bundle.read("findings.csv").decode("utf-8-sig")))
                    mfa = [row for row in rows if row["control"] == "MFA and Conditional Access"]
                    self.assertEqual(len(mfa), 4)
                    for row in mfa:
                        self.assertNotIn("0 required", str(row))
                        registration = row["finding_id"].startswith("authentication-registration-")
                        target = "registration report" if registration else "Conditional Access policy"
                        for key in ("recommendation", "guidance_first_action", "guidance_customer_short_action", "next_action"):
                            self.assertIn(target, row[key])
                            self.assertIn("Sign in again", row[key])
                    blocked = csv.DictReader(io.StringIO(bundle.read("blocked-access.csv").decode("utf-8-sig")))
                    categories = {r["source"]: r["category"] for r in blocked}
                    self.assertEqual(categories["Graph Authentication Registration"], "AUTHENTICATION_REQUIRED")
                    self.assertEqual(categories["Graph Conditional Access"], "GRAPH_INTERACTION_REQUIRED")
                return estate, json.loads(payload)

    def test_hosted_clients_use_scoped_metadata_without_promoting_permission_to_routing(self):
        estate, report = self.scan("complete", _HostedEstate)
        clients = {app["id"]: app for app in report["inventory"] if app.get("hosted_application")}
        self.assertEqual(set(clients), {estate.worker, estate.web, estate.function, estate.slot})
        self.assertEqual(clients[estate.worker]["linked_resources"][0]["identity_resource_id"], estate.identity)
        self.assertEqual(clients[estate.worker]["classification"], "AI permission context only")
        self.assertEqual(clients[estate.function]["linked_resources"][0]["identity_kind"], "SystemAssigned")
        findings = {f["resource_id"]: f for f in report["findings"] if f["control"] == "Hosted AI application"}
        self.assertEqual(set(findings), set(clients))
        self.assertEqual(findings[estate.function]["status"], "UNKNOWN")
        self.assertIn("enable HTTPS Only", findings[estate.web]["guidance"]["customer_short_action"])
        self.assertIn("portal.azurewebsites.net", findings[estate.web]["guidance"]["customer_missing_summary"])
        self.assertEqual(findings[estate.slot]["subject"]["type"], "Function App slot")
        self.assertIn("private endpoint present", findings[estate.slot]["guidance"]["customer_missing_summary"])
        self.assertIn("internal environment", findings[estate.worker]["guidance"]["customer_missing_summary"])
        gateway = next(i for i in report["inventory"] if i["id"] == estate.gateway)["ai_gateway_relationship"]
        self.assertFalse(gateway["matched_resource_ids"])
        self.assertEqual(gateway["service_url_host_count"], 1)
        self.assertEqual(gateway["api_default_route_match_count"], 0)
        self.assertEqual(gateway["hosted_app_references"], [{"resource_id": estate.web, "relationship": "API default"}])
        self.assertNotIn("policy_indicators", gateway)
        self.assertNotIn(estate.gateway + "/policies", estate.paths)
        for query in estate.queries:
            if query == CONNECTOR_QUERY or query.endswith((APP_PROJECTION, ENVIRONMENT_PROJECTION)):
                for token in ("appsettings", "configuration.secrets", "connectionstring", "authinfo.secret", "containers["):
                    self.assertNotIn(token, query.lower())
        self.assertFalse(any("/sites/" in path.lower() or "/containerapps/" in path.lower() for path in estate.paths))

    def test_application_projection_gaps_are_independent_of_ai_and_other_app_reads(self):
        for mode in ("denied", "empty", "limited", "blocked-connectors"):
            with self.subTest(mode=mode):
                estate, report = self.scan(mode, _HostedEstate)
                self.assertIn(estate.account, [r["id"] for r in report["inventory"]])
                self.assertIn(estate.account + "/deployments", estate.paths)
                self.assertNotIn("incomplete_inventory", report["metadata"])
                clients = {r["id"] for r in report["inventory"] if r.get("hosted_application")}
                self.assertEqual(clients, {"limited": {estate.web}, "blocked-connectors": {
                    estate.worker, estate.function}}.get(mode, set()))
                coverage = next(r for r in report["coverage_matrix"]
                                if r["subscription_id"] == estate.first and r["control"] == "Hosted AI applications")
                self.assertEqual(coverage["state"], "PARTIAL")
                self.assertFalse(any(item.get("permission") for item in report["operator_access"]["items"]
                                     if item["component"].startswith("Hosted application")))
                for finding in report["findings"]:
                    if finding["control"] == "Hosted AI application" and finding["resource_id"] not in clients:
                        self.assertEqual(finding["status"], "UNKNOWN")

    def test_graph_reauthentication_is_not_a_permission_or_a_zero_policy_result(self):
        estate, report = self.scan("reauth")
        self.assertIn(estate.project, [r["id"] for r in report["inventory"]])
        items = {r["component"]: r for r in report["operator_access"]["items"]}
        for component in ("Graph Conditional Access", "Graph Risky Users", "Graph Privileged Sign-ins"):
            self.assertEqual(items[component]["kind"], "INTERACTION_REQUIRED")
        optional = {"Graph User Resolution", "Graph Service Principal Resolution"}
        for component in optional | {"Graph Authentication Registration"}:
            self.assertEqual(items[component]["kind"], "SESSION")
            self.assertFalse(items[component]["permission"])
        self.assertFalse(optional.intersection(g["component"] for g in report["coverage_gaps"]))
        for source in report["sources"]:
            if source["component"] in optional and not source["complete"]:
                self.assertEqual((source["http_status"], source["error_code"]), (401, "InvalidAuthenticationToken"))
        findings = [f for f in report["findings"] if f["finding_id"].startswith("ca-mfa-")]
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(finding["status"], "UNKNOWN")
            self.assertIsNone(finding["evidence"][0]["data"]["matching_required_mfa_policy_ids"])
            self.assertIn("sign-in history", finding["recommendation"])

    def test_default_multi_scope_and_recovered_reads_drive_same_run_checks(self):
        for mode in ("complete", "recovered", "degraded"):
            with self.subTest(mode=mode):
                estate, report = self.scan(mode)
                self.assertEqual(2, len(report["subscriptions"]))
                if mode == "recovered":
                    self.assertEqual([[estate.first, estate.second]] * 6 + [[estate.first], [estate.second]], estate.batches)
                    self.assertNotIn("incomplete_inventory", report["metadata"])
                self.assertIn(estate.project, [r["id"] for r in report["inventory"]])
                sources = {(s["component"], s["scope"]) for s in report["sources"]}
                for parent in (estate.mg, estate.scope, estate.rg, estate.account, estate.project,
                               estate.vault, estate.gateway, estate.workspace):
                    for name in ("RBAC Assignments", "PIM roleEligibilityScheduleInstances",
                                 "PIM roleAssignmentScheduleInstances", "PIM roleManagementPolicyAssignments"):
                        self.assertIn((name, parent), sources, (name, parent))
                for name in ("AI Model Deployments", "AI RAI Policies", "Foundry Projects",
                             "AI Resource Diagnostic Settings", "Diagnostic Settings Categories"):
                    self.assertIn((name, estate.account), sources, name)
                for name in ("Microsoft Sentinel Onboarding", "Microsoft Sentinel Data Connectors",
                             "Microsoft Sentinel Analytics Rules", "Log Analytics Aggregate Ingestion",
                             "Log Analytics Tables", "Log Analytics Data Exports", "Microsoft Sentinel Health"):
                    self.assertIn((name, estate.workspace.lower()), {(n, s.lower()) for n, s in sources}, name)
                for name in ("Azure Policy Assignments", "Azure Policy Exemptions", "Cost Management Alerts",
                             "Cost Anomaly Scheduled Actions", "Activity Log Alerts", "Metric Alerts", "Scheduled Query Rules"):
                    self.assertIn((name, estate.scope), sources, name)
                self.assertIn(MANAGED_IDENTITY_QUERY, estate.queries)
                self.assertIn("/v1.0/servicePrincipals/" + estate.principal + "/owners", estate.paths)
                self.assertIn("/v1.0/groups/" + estate.group + "/owners", estate.paths)
                self.assertNotIn(estate.gateway + "/policies", estate.paths)
                for user in (estate.user, estate.member):
                    self.assertIn(("Graph Privileged Sign-ins", user), sources, user)
                findings = report["findings"]
                self.assertTrue(any("eligible-only" in f["title"] for f in findings))
                self.assertTrue(any(f["control"] == "AI data-plane access" for f in findings))
                self.assertTrue(any(f["control"] == "Defender for Cloud" and f["status"] == "FAIL" for f in findings))
                self.assertTrue(any(f["control"] == "Security logging" and f["resource_id"] == estate.project
                                    for f in findings))
                self.assertTrue(any(f["control"] == "Compromised identities" and f["severity"] == "CRITICAL"
                                    for f in report["findings"]))
                targeting = [f["evidence"][0]["data"]["policy_targeting"][0] for f in findings
                             if f["control"] == "MFA and Conditional Access"]
                self.assertEqual(2, len(targeting))
                self.assertEqual(["mfa", "passwordChange"], targeting[0]["configured_risk_response"]["builtInControls"])
                self.assertEqual([estate.principal], [x["principal_id"] for x in report["access_reviews"]])
                metrics = next(f for f in report["findings"] if f["finding_id"].startswith("consumption-alerts-"))
                self.assertEqual("REVIEW", metrics["status"])
                self.assertEqual(1, metrics["evidence"][0]["data"]["enabled_rule_count"])
                self.assertEqual("Active", next(b for b in report["budget_assessments"]
                                                 if b["kind"] == "budget-coverage")["subscription_alerts"][0]["status"])
                if mode == "degraded":
                    self.assertIsNone(report["summary"]["resource_group_count"])
                    self.assertIn(estate.vault, [r["id"] for r in report["inventory"]])
                    self.assertIn(estate.workspace, [r["id"] for r in report["inventory"]])
                    self.assertEqual({"Responsible AI configuration", "AI model lifecycle"},
                                     {f["control"] for f in findings if f["status"] == "UNKNOWN"
                                      and f.get("resource_id") == estate.account and
                                      f["control"] in {"Responsible AI configuration", "AI model lifecycle"}})
                    self.assertTrue(any(f["finding_id"].startswith("sentinel-onboarding-unknown")
                                        for f in report["findings"]))
                else:
                    self.assertTrue(any(f["resource_id"] == estate.account + "/deployments/vision"
                                        and f["control"] == "AI model lifecycle" for f in findings))
                    self.assertFalse(report["coverage_gaps"], [g["component"] for g in report["coverage_gaps"]])

    def test_default_partial_pages_and_failed_subscriptions_do_not_hide_independent_checks(self):
        for mode in ("persistent", "partial"):
            with self.subTest(mode=mode):
                estate, report = self.scan(mode)
                self.assertEqual({estate.first: ["AI Resource Inventory"]}, report["metadata"]["incomplete_inventory"])
                counts = {s["subscription_id"]: s["inventory_count"] for s in report["subscription_summary"]}
                # Partial AI rows identify a central workspace in the second subscription.
                self.assertEqual({estate.first: None, estate.second: 1 if mode == "partial" else 0}, counts)
                self.assertIsNone(report["summary"]["inventory_count"])
                self.assertIn(estate.scope + "/providers/Microsoft.Security/pricings", estate.paths)
                self.assertIn(estate.scope + "/providers/Microsoft.CostManagement/alerts", estate.paths)
                self.assertIn("/v1.0/identity/conditionalAccess/policies", estate.paths)
                coverage = {r["control"]: r["state"] for r in report["coverage_matrix"]
                            if r["subscription_id"] == estate.first}
                for control in ("RBAC and PIM", "Azure Policy", "Monitoring", "Defender for Cloud", "Microsoft Sentinel"):
                    self.assertNotEqual("ASSESSED", coverage[control], control)
                self.assertEqual("ASSESSED", coverage["Cost Management"])
                self.assertNotEqual("ASSESSED", coverage["Hosted AI applications"])
                self.assertEqual("PARTIAL", next(r["state"] for r in report["coverage_matrix"]
                                                if not r["subscription_id"] and r["control"] == "Microsoft Graph"))
                if mode == "partial":
                    self.assertEqual({estate.account, estate.project, estate.ml, estate.workspace},
                                     {r["id"] for r in report["inventory"]})
                    self.assertIn(estate.account + "/deployments", estate.paths)
                    self.assertIn(estate.ml + "/providers/Microsoft.Insights/diagnosticSettings", estate.paths)
                else:
                    self.assertEqual(8, len(estate.batches))
                    self.assertFalse(report["inventory"])


class CliScopeTests(unittest.TestCase):
    def test_worker_count_is_positive_and_documented(self):
        help_text = build_parser().format_help()
        self.assertIn("--workers WORKERS", help_text)
        self.assertIn("use 1 for serial", help_text)
        self.assertIn("default: 16", help_text)
        self.assertIn("Typical live baseline: Reader", help_text)
        self.assertIn("Log Analytics Data Reader", help_text)
        self.assertIn("Microsoft Graph identity evidence is separate", help_text)
        self.assertIn("--include-apim-policy-routing", help_text)
        with self.assertRaises(SystemExit) as raised:
            main(["--workers", "0"])
        self.assertEqual(2, raised.exception.code)
        self.assertEqual(
            16,
            inspect.signature(run_live_scan).parameters["workers"].default,
        )
        self.assertEqual(
            16,
            inspect.signature(LiveAzureCollector).parameters[
                "workers"
            ].default,
        )
        self.assertEqual(16, build_parser().parse_args([]).workers)
        self.assertFalse(
            build_parser().parse_args([]).include_apim_policy_routing
        )
        self.assertTrue(
            build_parser()
            .parse_args(["--include-apim-policy-routing"])
            .include_apim_policy_routing
        )
        self.assertFalse(
            inspect.signature(run_live_scan).parameters[
                "include_apim_policy_routing"
            ].default
        )
        self.assertFalse(
            inspect.signature(LiveAzureCollector).parameters[
                "include_apim_policy_routing"
            ].default
        )

    def test_no_selector_flows_to_collector_as_all_enabled_subscriptions(self):
        progress_stream = io.StringIO()
        collector = _SubscriptionOnlyCollector(
            cli=_FakeCli(),
            progress=ProgressReporter(stream=progress_stream),
            include_graph=False,
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report"
            with patch(
                "aixsec.scanner.LiveAzureCollector",
                return_value=collector,
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    result = main(
                        [
                            "--output",
                            str(output),
                            "--no-zip",
                            "--skip-graph",
                        ]
                    )

            self.assertEqual(0, result)
            self.assertFalse(collector.explicit_subscription_scope)
            self.assertEqual(
                [
                    "11111111-1111-1111-1111-111111111111",
                    "22222222-2222-2222-2222-222222222222",
                ],
                collector.observed_subscription_ids,
            )
            report = json.loads(
                (output / "report.json").read_text(encoding="utf-8")
            )
            self.assertEqual(2, len(report["subscriptions"]))
            self.assertEqual(report["tenant_display"]["name"], "Example directory")
            self.assertIn(
                "Confirming readable subscription scope: started "
                "(workers=1)",
                progress_stream.getvalue(),
            )

    def test_blank_explicit_selector_aborts_before_live_scan(self):
        with patch("aixsec.cli.run_live_scan") as run_live_scan:
            with self.assertRaises(SystemExit) as raised:
                main(["--subscription", " , "])
        self.assertEqual(2, raised.exception.code)
        run_live_scan.assert_not_called()

    def test_windows_powershell_auto_open_requires_marker_and_tty(self):
        class _Tty:
            @staticmethod
            def isatty():
                return True

        class _NotTty:
            @staticmethod
            def isatty():
                return False

        self.assertTrue(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                True,
                platform="win32",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="linux",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={"AIXSEC_WINDOWS_POWERSHELL": "1"},
                stdin=_NotTty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={},
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )
        self.assertFalse(
            _should_auto_open_report(
                False,
                platform="win32",
                environment={
                    "AIXSEC_WINDOWS_POWERSHELL": "1",
                    "CI": "true",
                },
                stdin=_Tty(),
                stdout=_Tty(),
            )
        )

    def test_report_opener_uses_resolved_local_path_with_spaces(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "report output" / "index.html"
            report.parent.mkdir()
            report.write_text("synthetic", encoding="utf-8")
            with patch("aixsec.cli.os.startfile", create=True) as startfile:
                _open_report(report)
            startfile.assert_called_once_with(str(report.resolve()))

    def test_opener_failure_does_not_change_successful_scan_exit(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "index.html"
            report.write_text("synthetic", encoding="utf-8")
            output = io.StringIO()
            error = io.StringIO()
            with (
                patch(
                    "aixsec.cli.run_fixture_scan",
                    return_value={"html": report},
                ),
                patch(
                    "aixsec.cli._should_auto_open_report",
                    return_value=True,
                ),
                patch(
                    "aixsec.cli._open_report",
                    side_effect=OSError("synthetic opener failure"),
                ),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(error),
            ):
                result = main(["--demo"])
        self.assertEqual(0, result)
        self.assertIn("report generated", output.getvalue().lower())
        self.assertIn("browser could not be opened", error.getvalue())

    def test_quiet_keeps_stdout_result_and_suppresses_stderr_progress(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "index.html"
            report.write_text("synthetic", encoding="utf-8")
            output = io.StringIO()
            error = io.StringIO()

            def fake_fixture_scan(
                fixture,
                output_directory,
                *,
                create_zip,
                progress,
            ):
                with progress.phase("synthetic phase", workers=1):
                    progress.start_batch(
                        "synthetic reads",
                        1,
                        workers=1,
                    )
                    progress.advance_batch(succeeded=False)
                    progress.finish_batch()
                return {"html": report}

            with (
                patch(
                    "aixsec.cli.run_fixture_scan",
                    side_effect=fake_fixture_scan,
                ),
                patch(
                    "aixsec.cli._should_auto_open_report",
                    return_value=False,
                ),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(error),
            ):
                result = main(["--demo", "--quiet"])
        self.assertEqual(0, result)
        self.assertIn("AIxSec report generated:", output.getvalue())
        self.assertEqual("", error.getvalue())


if __name__ == "__main__":
    unittest.main()
