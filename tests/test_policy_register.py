import unittest
from copy import deepcopy

from aixsec.assessment.policy import POLICY_IDS, build_policy_evidence
from aixsec.assessment.policy_register import build_policy_register, policy_register_rows_csv

SUB_A = "11111111-1111-1111-1111-111111111111"
SUB_B = "22222222-2222-2222-2222-222222222222"
ROOT = "/providers/Microsoft.Management/managementGroups/corp-root"
ACCOUNTS = "Microsoft.CognitiveServices/accounts"
SEARCH = "Microsoft.Search/searchServices"
DEPLOYMENTS = "Microsoft.CognitiveServices/accounts/deployments"
NETWORK = POLICY_IDS["network_restrict"]
PRIVATE_LINK_AUDIT = POLICY_IDS["private_endpoint_audit"]
LOCAL_AUTH = POLICY_IDS["local_auth"]
MODEL_ELIGIBILITY = POLICY_IDS["model_eligibility"]
ACCOUNT_KEYS_DINE = "55eff01b-f2bd-4c32-9203-db285f709d30"
SEARCH_KEYS_DINE = "d45520cb-31ca-44ba-8da2-fcf914608544"

NETWORK_RULE = {
    "anyOf": [
        {
            "allOf": [
                {"field": "type", "equals": ACCOUNTS},
                {"field": "Microsoft.CognitiveServices/accounts/publicNetworkAccess", "notEquals": "Disabled"},
                {"field": "Microsoft.CognitiveServices/accounts/networkAcls.defaultAction", "notEquals": "Deny"},
            ]
        },
        {
            "allOf": [
                {"field": "type", "equals": SEARCH},
                {"field": "Microsoft.Search/searchServices/publicNetworkAccess", "notEquals": "Disabled"},
                {"field": "Microsoft.Search/searchServices/networkRuleSet.ipRules[*].value", "exists": "false"},
            ]
        },
    ]
}
PRIVATE_LINK_RULE = {
    "anyOf": [
        {
            "allOf": [
                {"field": "type", "equals": service},
                {
                    "count": {
                        "field": f"{service}/privateEndpointConnections[*]",
                        "where": {
                            "field": f"{service}/privateEndpointConnections[*].privateLinkServiceConnectionState.status",
                            "equals": "Approved",
                        },
                    },
                    "less": 1,
                },
            ]
        }
        for service in (ACCOUNTS, SEARCH)
    ]
}


def _definition_id(guid, scope=""):
    return f"{scope}/providers/Microsoft.Authorization/policyDefinitions/{guid}"


def _definition(guid, version, rule, *, effects=("Audit", "Deny", "Disabled"), default="Audit", parameters=None, scope="", policy_type="BuiltIn"):
    return {
        "id": _definition_id(guid, scope),
        "name": guid,
        "type": "Microsoft.Authorization/policyDefinitions",
        "properties": {
            "displayName": f"Synthetic {guid[:8]}",
            "policyType": policy_type,
            "mode": "Indexed",
            "version": version,
            "parameters": {
                "effect": {"type": "String", "allowedValues": list(effects), "defaultValue": default},
                **(parameters or {}),
            },
            "policyRule": {"if": rule, "then": {"effect": "[parameters('effect')]"}},
        },
    }


def _assignment(name, definition, scope, effect="Deny", *, mode="Default", observed=None, not_scopes=None, selectors=None, parameters=None, overrides=None, version=None):
    properties = {
        "displayName": name,
        "scope": scope,
        "policyDefinitionId": definition["id"],
        "enforcementMode": mode,
        "parameters": {"effect": {"value": effect}, **(parameters or {})},
    }
    if not_scopes:
        properties["notScopes"] = not_scopes
    if selectors:
        properties["resourceSelectors"] = selectors
    if overrides:
        properties["overrides"] = overrides
    if version:
        properties["definitionVersion"] = version
    return {
        "id": f"{scope}/providers/Microsoft.Authorization/policyAssignments/{name}",
        "name": name,
        "properties": properties,
        "observedAtScopes": observed or [scope],
    }


def _resource(name, resource_type, subscription, group="rg-ai", *, kind=None, location="eastus"):
    return {
        "id": f"/subscriptions/{subscription}/resourceGroups/{group}/providers/{resource_type}/{name}",
        "name": name,
        "type": resource_type,
        "kind": kind,
        "location": location,
        "resource_group": group,
        "subscription_id": subscription,
    }


def _sources(subscriptions, skip=()):
    result = []
    for subscription in subscriptions:
        scope = f"/subscriptions/{subscription}"
        for component in ("Azure Policy Assignments", "Azure Policy Exemptions", "Azure Policy Enrollments", "Azure Policy States"):
            if (component, subscription) in skip:
                continue
            result.append(
                {
                    "component": component,
                    "scope": scope,
                    "complete": True,
                    "item_count": 0,
                    "url": f"https://management.azure.com{scope}/providers/Microsoft.Authorization/x?api-version=1",
                }
            )
    return result


def _register(assignments, definitions, inventory, *, subscriptions=(SUB_A, SUB_B), exemptions=(), states=(), enrollments=(), instances=None, deployments=None, skip=(), gaps=(), extra_sources=(), snapshot_extra=None, drop_enablement=False):
    subs = [
        {
            "subscriptionId": subscription,
            "displayName": f"Sub {subscription[0].upper()}",
            "managementGroupAncestorsChain": [{"name": "corp-root", "displayName": "Tenant Root Group"}],
        }
        for subscription in subscriptions
    ]
    snapshot = {
        "metadata": {"generated_at": "2026-12-16T00:00:00Z"},
        "subscriptions": subs,
        "resources": list(inventory),
        "policy": {
            "assignments": list(assignments),
            "definitions": {item["id"].lower(): item for item in definitions},
            "exemptions": list(exemptions),
            "states": list(states),
            "enrollments": list(enrollments),
            "assignment_instances": instances or {},
        },
        "ai_details": {"deployments": deployments or {}},
    }
    payload = {
        "metadata": {"generated_at": "2026-12-16T00:00:00Z"},
        "subscriptions": subs,
        "inventory": list(inventory),
        "sources": _sources(subscriptions, skip)
        + _read_sources(subscriptions, deployments or {}, skip)
        + list(extra_sources),
        "coverage_gaps": list(gaps),
        "policy_decisions": [],
        "findings": [],
    }
    if snapshot_extra is not None:
        # Defender plans, Sentinel workspaces and enablement compliance, judged from the same recorded reads.
        policy = {**snapshot["policy"], **snapshot_extra.get("policy", {})}
        snapshot.update({**snapshot_extra, "policy": policy, "sources": payload["sources"], "coverage_gaps": payload["coverage_gaps"]})
    payload["policy_evidence"] = build_policy_evidence(snapshot)
    if drop_enablement:
        payload["policy_evidence"].pop("enablement")
    return build_policy_register(payload)


def _read_sources(subscriptions, deployments, skip):
    """The completed inventory and deployment reads the collector records, unless a test skips them by scope."""
    result = []
    scope = ",".join(subscriptions)
    if ("AI Resource Inventory", scope) not in skip:
        result.append({"component": "AI Resource Inventory", "scope": scope, "method": "POST", "complete": True, "item_count": 0, "page_count": 1})
    for account, items in deployments.items():
        if items is not None and ("AI Model Deployments", account) not in skip:
            result.append({"component": "AI Model Deployments", "scope": account, "method": "GET", "complete": True, "item_count": len(items), "page_count": 1})
    return result


def _row(register, guid, scope=""):
    return next(row for row in register["rows"] if row["definition_id"] == _definition_id(guid, scope).lower())


def _targets(row):
    coverage = row["coverage"]
    return {item["name"]: item for item in coverage["subscriptions"] + coverage["resources"]}


NETWORK_DEFINITION = _definition(NETWORK, "3.3.0", NETWORK_RULE)


class PolicyCoverageTests(unittest.TestCase):
    def test_tenant_root_deny_reaches_every_subscription_and_matching_resource(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"])
        inventory = [
            _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices"),
            _resource("search-b", SEARCH, SUB_B),
            _resource("ml-b", "Microsoft.MachineLearningServices/workspaces", SUB_B),
            {
                **_resource("foundry-a", ACCOUNTS, SUB_A),
                "id": f"/subscriptions/{SUB_A}/resourceGroups/rg-ai/providers/{ACCOUNTS}/foundry-a/projects/proj",
                "name": "foundry-a/proj",
                "type": f"{ACCOUNTS}/projects",
            },
        ]
        row = _row(_register([root], [NETWORK_DEFINITION], inventory), NETWORK)
        targets = _targets(row)

        self.assertEqual({"Sub 1", "Sub 2", "foundry-a", "search-b"}, set(targets))
        self.assertTrue(all(item["result"] == "APPLIED" and item["effect"] == "deny" for item in targets.values()))
        self.assertEqual("Deny everywhere in scope", row["outcome"])
        self.assertEqual("CONFIGURED", row["band"])
        self.assertEqual("No gap", row["missing"][0]["label"])

    def test_excluded_and_exempt_targets_are_named_with_their_reason(self):
        root = _assignment(
            "root-network",
            NETWORK_DEFINITION,
            ROOT,
            observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"],
            not_scopes=[f"/subscriptions/{SUB_B}/resourceGroups/rg-lab"],
        )
        waived = _resource("foundry-x", ACCOUNTS, SUB_A, kind="AIServices")
        exemption = {
            "id": f"{waived['id']}/providers/Microsoft.Authorization/policyExemptions/vendor-test",
            "properties": {"policyAssignmentId": root["id"], "exemptionCategory": "Waiver"},
            "observedAtScopes": [f"/subscriptions/{SUB_A}"],
        }
        inventory = [
            waived,
            _resource("foundry-y", ACCOUNTS, SUB_A, kind="AIServices"),
            _resource("search-lab", SEARCH, SUB_B, "rg-lab"),
            _resource("search-prod", SEARCH, SUB_B, "rg-prod"),
        ]
        row = _row(_register([root], [NETWORK_DEFINITION], inventory, exemptions=[exemption]), NETWORK)
        targets = _targets(row)

        self.assertEqual("EXEMPT", targets["foundry-x"]["result"])
        self.assertIn("Waiver", targets["foundry-x"]["reasons"][0])
        self.assertEqual("EXCLUDED", targets["search-lab"]["result"])
        self.assertIn("notScope", targets["search-lab"]["reasons"][0])
        self.assertEqual(("APPLIED", "deny"), (targets["foundry-y"]["result"], targets["foundry-y"]["effect"]))
        self.assertEqual(("APPLIED", "deny"), (targets["search-prod"]["result"], targets["search-prod"]["effect"]))
        self.assertEqual("PARTIAL", targets["Sub 1"]["result"])
        self.assertEqual("PARTIAL", targets["Sub 2"]["result"])
        named = {line["label"]: line for line in row["missing"]}
        self.assertEqual(waived["id"], named["foundry-x"]["id"])
        self.assertIn("search-lab", named)

    def test_weaker_or_exempted_assignments_do_not_cancel_an_inherited_deny(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}"])
        disabled = _assignment("sub-disabled", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}", "Disabled")
        audit = _assignment("sub-audit", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}", "Audit")
        foundry = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        exemption = {
            "id": f"{foundry['id']}/providers/Microsoft.Authorization/policyExemptions/audit-only",
            "properties": {"policyAssignmentId": audit["id"], "exemptionCategory": "Mitigated"},
        }
        row = _row(
            _register([root, disabled, audit], [NETWORK_DEFINITION], [foundry], subscriptions=(SUB_A,), exemptions=[exemption]),
            NETWORK,
        )
        target = _targets(row)["foundry-a"]
        self.assertEqual(("APPLIED", "deny"), (target["result"], target["effect"]))
        self.assertIn("root-network", target["by"])
        self.assertEqual({"deny", "disabled"}, {layer["effect"] for layer in target["layers"]})
        self.assertEqual(["exempt"], [item["reach"] for item in target["blocked"]])

    def test_child_assignment_fills_its_own_exclusion_but_not_a_sibling(self):
        excluded = [f"/subscriptions/{SUB_A}/resourceGroups/rg-1", f"/subscriptions/{SUB_A}/resourceGroups/rg-2"]
        child = _assignment("rg1-network", NETWORK_DEFINITION, excluded[0])
        inventory = [
            _resource("foundry-1", ACCOUNTS, SUB_A, "rg-1", kind="AIServices"),
            _resource("foundry-2", ACCOUNTS, SUB_A, "rg-2", kind="AIServices"),
        ]
        observed = [f"/subscriptions/{SUB_A}"]
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=observed, not_scopes=excluded)
        targets = _targets(_row(_register([root, child], [NETWORK_DEFINITION], inventory, subscriptions=(SUB_A,)), NETWORK))
        self.assertEqual(("APPLIED", "deny"), (targets["foundry-1"]["result"], targets["foundry-1"]["effect"]))
        self.assertIn("rg1-network", targets["foundry-1"]["by"])
        self.assertEqual("EXCLUDED", targets["foundry-2"]["result"])
        self.assertEqual("PARTIAL", targets["Sub 1"]["result"])
        self.assertTrue(any("rg-2" in reason for reason in targets["Sub 1"]["reasons"]))

        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=observed, not_scopes=excluded[:1])
        targets = _targets(_row(_register([root, child], [NETWORK_DEFINITION], inventory, subscriptions=(SUB_A,)), NETWORK))
        self.assertEqual(("APPLIED", "deny"), (targets["Sub 1"]["result"], targets["Sub 1"]["effect"]))

    def test_a_waiver_over_a_child_assignments_whole_scope_means_it_denies_nothing_there(self):
        group = f"/subscriptions/{SUB_A}/resourceGroups/rg-research"
        child = _assignment("research-deny", NETWORK_DEFINITION, group)
        first = _resource("foundry-r1", ACCOUNTS, SUB_A, "rg-research", kind="AIServices")
        second = _resource("foundry-r2", ACCOUNTS, SUB_A, "rg-research", kind="AIServices")

        def waiver(scope, name, expires="2027-01-15T00:00:00Z"):
            return {
                "id": f"{scope}/providers/Microsoft.Authorization/policyExemptions/{name}",
                "properties": {"policyAssignmentId": child["id"], "exemptionCategory": "Waiver", "expiresOn": expires},
            }

        def coverage(assignments, exemptions):
            row = _row(_register(assignments, [NETWORK_DEFINITION], [first, second], subscriptions=(SUB_A,), exemptions=exemptions), NETWORK)
            return row, _targets(row)

        row, targets = coverage([child], [waiver(group, "research-waiver")])
        sub = targets["Sub 1"]
        self.assertEqual(("NOT_APPLIED", None), (sub["result"], sub["effect"]))
        self.assertEqual([], sub["layers"])
        self.assertEqual([("exempt", group.lower())], [(item["reach"], item["part"]) for item in sub["blocked"]])
        self.assertTrue(any("research-waiver" in reason and "whole scope" in reason for reason in sub["reasons"]))
        self.assertEqual({"EXEMPT"}, {targets[name]["result"] for name in ("foundry-r1", "foundry-r2")})
        # The assignment itself stays listed as configured Deny, with its exemption.
        assignment = next(item for item in row["assignments"] if "research-deny" in item["assignment_name"])
        self.assertEqual("deny", assignment["effect_class"])
        self.assertEqual(["Waiver"], [item["category"] for item in assignment["exemptions"]])
        self.assertTrue(any("exemption" in line["text"] for line in row["action"]))

        # A waiver for one resource leaves the rest of the group covered.
        _, targets = coverage([child], [waiver(first["id"], "one-account")])
        sub = targets["Sub 1"]
        self.assertEqual(("PARTIAL", "deny"), (sub["result"], sub["effect"]))
        self.assertIn("except Waiver exemption one-account", sub["reasons"][0])
        self.assertEqual("EXEMPT", targets["foundry-r1"]["result"])
        self.assertEqual(("APPLIED", "deny"), (targets["foundry-r2"]["result"], targets["foundry-r2"]["effect"]))

        # An expired waiver removes nothing.
        _, targets = coverage([child], [waiver(group, "old-waiver", "2026-01-01T00:00:00Z")])
        self.assertEqual(("PARTIAL", "deny"), (targets["Sub 1"]["result"], targets["Sub 1"]["effect"]))
        self.assertTrue(targets["Sub 1"]["reasons"][0].endswith("covers only rg-research (resource group)"))
        self.assertEqual({"APPLIED"}, {targets[name]["result"] for name in ("foundry-r1", "foundry-r2")})

        # Another assignment still applies across the subscription; the waived child adds nothing to it.
        audit = _assignment("sub-audit", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}", "Audit")
        _, targets = coverage([audit, child], [waiver(group, "research-waiver")])
        sub = targets["Sub 1"]
        self.assertEqual(("APPLIED", "audit"), (sub["result"], sub["effect"]))
        self.assertEqual(["audit"], [layer["effect"] for layer in sub["layers"]])
        self.assertTrue(any("research-waiver" in note for note in sub["notes"]))
        self.assertEqual(("APPLIED", "audit"), (targets["foundry-r1"]["result"], targets["foundry-r1"]["effect"]))

    def test_subscription_audit_and_resource_group_deny_both_stay_visible(self):
        audit = _assignment("sub-audit", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}", "Audit")
        deny = _assignment("secure-deny", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}/resourceGroups/rg-secure")
        inventory = [
            _resource("foundry-secure", ACCOUNTS, SUB_A, "rg-secure", kind="AIServices"),
            _resource("foundry-open", ACCOUNTS, SUB_A, "rg-open", kind="AIServices"),
        ]
        row = _row(_register([audit, deny], [NETWORK_DEFINITION], inventory), NETWORK)
        targets = _targets(row)
        self.assertEqual(("APPLIED", "audit"), (targets["Sub 1"]["result"], targets["Sub 1"]["effect"]))
        self.assertTrue(any("Deny applies to rg-secure" in note for note in targets["Sub 1"]["notes"]))
        self.assertEqual({"audit", "deny"}, {layer["effect"] for layer in targets["Sub 1"]["layers"]})
        self.assertEqual("deny", targets["foundry-secure"]["effect"])
        self.assertEqual("audit", targets["foundry-open"]["effect"])
        self.assertEqual("NOT_APPLIED", targets["Sub 2"]["result"])
        self.assertTrue(any("change the effect to Deny" in line["text"] for line in row["action"]))

    def test_resource_selector_groups_match_any_group_and_every_selector_in_it(self):
        selectors = [
            {
                "name": "eu-accounts",
                "selectors": [
                    {"kind": "resourceLocation", "in": ["westeurope"]},
                    {"kind": "resourceType", "in": [ACCOUNTS]},
                ],
            },
            {"name": "search", "selectors": [{"kind": "resourceType", "in": [SEARCH]}]},
        ]
        rollout = _assignment("network-rollout", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}", selectors=selectors)
        inventory = [
            _resource("foundry-eu", ACCOUNTS, SUB_A, kind="AIServices", location="westeurope"),
            _resource("foundry-us", ACCOUNTS, SUB_A, kind="AIServices", location="eastus"),
            _resource("search-us", SEARCH, SUB_A, location="eastus"),
        ]
        targets = _targets(_row(_register([rollout], [NETWORK_DEFINITION], inventory, subscriptions=(SUB_A,)), NETWORK))
        self.assertEqual("deny", targets["foundry-eu"]["effect"])
        self.assertEqual("OUT_OF_ROLLOUT", targets["foundry-us"]["result"])
        self.assertEqual("deny", targets["search-us"]["effect"])

    def test_audit_only_definition_never_reads_as_enforced(self):
        definition = _definition(PRIVATE_LINK_AUDIT, "1.0.0", PRIVATE_LINK_RULE, effects=("Audit", "Disabled"))
        assignment = _assignment("private-link", definition, f"/subscriptions/{SUB_A}", "Audit")
        inventory = [_resource(f"foundry-{index}", ACCOUNTS, SUB_A, kind="AIServices") for index in range(3)]
        states = [
            {
                "subscriptionId": SUB_A,
                "resourceId": item["id"],
                "policyAssignmentId": assignment["id"],
                "policyDefinitionId": definition["id"],
                "complianceState": "NonCompliant",
            }
            for item in inventory
        ]
        row = _row(_register([assignment], [definition], inventory, subscriptions=(SUB_A,), states=states), PRIVATE_LINK_AUDIT)
        self.assertEqual("Audit", row["strongest_effect"])
        self.assertEqual("Audit everywhere in scope", row["outcome"])
        self.assertEqual("VERIFY_DECIDE", row["band"])
        self.assertEqual({"NonCompliant": 3}, row["states"]["counts"])
        self.assertFalse(any("Deny" in line["text"] for line in row["action"]))
        self.assertTrue(any("can only report" in line["text"] for line in row["action"]))

        row = _row(_register([assignment], [definition], inventory, subscriptions=(SUB_A,)), PRIVATE_LINK_AUDIT)
        self.assertEqual("VERIFY_DECIDE", row["band"])
        self.assertTrue(any("compliance results" in line["text"] for line in row["action"]))

    def test_model_eligibility_deny_without_restrictions_restricts_no_deployment(self):
        definition = _definition(
            MODEL_ELIGIBILITY,
            "1.0.1",
            {"field": "type", "equals": DEPLOYMENTS},
            default="Deny",
            parameters={
                "onlyAllowDirectFromAzure": {"type": "Boolean", "defaultValue": False},
                "denyPreviewModels": {"type": "Boolean", "defaultValue": False},
            },
        )
        assignment = _assignment(
            "model-eligibility",
            definition,
            f"/subscriptions/{SUB_A}",
            parameters={"onlyAllowDirectFromAzure": {"value": False}, "denyPreviewModels": {"value": False}},
        )
        foundry = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        unread = _resource("foundry-b", ACCOUNTS, SUB_A, kind="OpenAI")
        deployments = {
            foundry["id"].lower(): [
                {
                    "id": f"{foundry['id']}/deployments/chat",
                    "name": "chat",
                    "properties": {"model": {"format": "OpenAI", "name": "gpt-4o", "version": "2024-08-06"}},
                    "sku": {"name": "Standard"},
                }
            ],
            unread["id"].lower(): None,
        }
        row = _row(
            _register([assignment], [definition], [foundry, unread], subscriptions=(SUB_A,), deployments=deployments),
            MODEL_ELIGIBILITY,
        )
        targets = _targets(row)
        self.assertNotIn("foundry-a", targets)
        self.assertEqual("unrestricted", targets["foundry-a/chat"]["effect"])
        self.assertEqual(["foundry-b"], [item["name"] for item in row["coverage"]["unread_accounts"]])
        self.assertNotEqual("CONFIGURED", row["band"])

    def test_unread_exemptions_or_a_different_definition_version_leave_the_effect_unverified(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"])
        gap = {"component": "Azure Policy Exemptions", "scope": f"/subscriptions/{SUB_B}"}
        row = _row(
            _register(
                [root],
                [NETWORK_DEFINITION],
                [_resource("search-b", SEARCH, SUB_B)],
                skip=[("Azure Policy Exemptions", SUB_B)],
                gaps=[gap],
            ),
            NETWORK,
        )
        targets = _targets(row)
        self.assertEqual("deny", targets["Sub 1"]["effect"])
        self.assertEqual("UNVERIFIED", targets["Sub 2"]["result"])
        self.assertEqual("UNVERIFIED", targets["search-b"]["result"])
        self.assertIn("exemptions", targets["search-b"]["hints"])
        self.assertTrue(any("policyExemptions/read" in line["text"] for line in row["action"]))

        definition = _definition(LOCAL_AUTH, "1.1.0", {"field": "type", "equals": ACCOUNTS})
        pinned = _assignment("keys", definition, f"/subscriptions/{SUB_A}", version="1.0.*")
        targets = _targets(_row(_register([pinned], [definition], [], subscriptions=(SUB_A,)), LOCAL_AUTH))
        self.assertEqual("UNVERIFIED", targets["Sub 1"]["result"])
        self.assertIn("definition version", targets["Sub 1"]["reasons"][0])

    def test_enroll_mode_enforces_only_on_current_enrollments(self):
        root = _assignment(
            "root-network",
            NETWORK_DEFINITION,
            ROOT,
            mode="Enroll",
            observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"],
        )

        def enrollment(group, instance):
            return {
                "id": f"/subscriptions/{SUB_A}/resourceGroups/{group}/providers/Microsoft.Authorization/policyEnrollments/{group}-enroll",
                "properties": {"policyAssignmentId": root["id"], "policyAssignmentInstanceId": instance},
                "observedAtScopes": [f"/subscriptions/{SUB_A}"],
            }

        inventory = [
            _resource("foundry-1", ACCOUNTS, SUB_A, "rg-1", kind="AIServices"),
            _resource("foundry-2", ACCOUNTS, SUB_A, "rg-2", kind="AIServices"),
            _resource("search-b", SEARCH, SUB_B),
        ]
        row = _row(
            _register(
                [root],
                [NETWORK_DEFINITION],
                inventory,
                enrollments=[enrollment("rg-1", "current"), enrollment("rg-2", "before-recreate")],
                instances={root["id"].lower(): "current"},
                skip=[("Azure Policy Enrollments", SUB_B)],
            ),
            NETWORK,
        )
        targets = _targets(row)
        self.assertEqual("deny", targets["foundry-1"]["effect"])
        self.assertEqual("unenrolled", targets["foundry-2"]["effect"])
        self.assertEqual("unenrolled", targets["Sub 1"]["effect"])
        self.assertTrue(any("Deny applies to rg-1" in note for note in targets["Sub 1"]["notes"]))
        self.assertEqual("UNVERIFIED", targets["search-b"]["result"])
        self.assertIn("enrollments", targets["search-b"]["hints"])
        record = row["assignments"][0]
        self.assertEqual("Deny on enrolled resources only", record["effect_label"])
        self.assertEqual([True, False], [item["current"] for item in record["enrollments"]])

    def test_location_override_sets_the_effect_for_resources_in_that_location(self):
        regional = _assignment(
            "network-by-region",
            NETWORK_DEFINITION,
            f"/subscriptions/{SUB_A}",
            "Audit",
            overrides=[{"kind": "policyEffect", "value": "Deny", "selectors": [{"kind": "resourceLocation", "in": ["westeurope"]}]}],
        )
        inventory = [
            _resource("foundry-eu", ACCOUNTS, SUB_A, kind="AIServices", location="westeurope"),
            _resource("foundry-us", ACCOUNTS, SUB_A, kind="AIServices", location="eastus"),
            _resource("foundry-nowhere", ACCOUNTS, SUB_A, kind="AIServices", location=None),
        ]
        targets = _targets(_row(_register([regional], [NETWORK_DEFINITION], inventory, subscriptions=(SUB_A,)), NETWORK))
        self.assertEqual("deny", targets["foundry-eu"]["effect"])
        self.assertEqual("audit", targets["foundry-us"]["effect"])
        self.assertEqual("UNVERIFIED", targets["foundry-nowhere"]["result"])
        self.assertIn("override", targets["foundry-nowhere"]["hints"])
        self.assertEqual("UNVERIFIED", targets["Sub 1"]["result"])

    def test_location_list_parameter_limits_a_deploy_policy_to_listed_regions(self):
        scope = f"/subscriptions/{SUB_A}"
        rule = {
            "allOf": [
                {"field": "type", "equals": ACCOUNTS},
                {
                    "anyOf": [
                        {"value": "[first(parameters('resourceLocationList'))]", "equals": "*"},
                        {"field": "location", "in": "[parameters('resourceLocationList')]"},
                    ]
                },
            ]
        }
        definition = _definition(
            "70000000-0000-0000-0000-000000000009",
            "1.0.0",
            rule,
            effects=("DeployIfNotExists", "Disabled"),
            default="DeployIfNotExists",
            parameters={"resourceLocationList": {"type": "Array", "defaultValue": ["*"]}},
            scope=scope,
            policy_type="Custom",
        )
        assignment = _assignment(
            "diagnostics-eu",
            definition,
            scope,
            "DeployIfNotExists",
            parameters={"resourceLocationList": {"value": ["westeurope"]}},
        )
        inventory = [
            _resource("foundry-eu", ACCOUNTS, SUB_A, kind="AIServices", location="westeurope"),
            _resource("foundry-us", ACCOUNTS, SUB_A, kind="AIServices", location="eastus"),
        ]
        row = _row(_register([assignment], [definition], inventory, subscriptions=(SUB_A,)), "70000000-0000-0000-0000-000000000009", scope)
        targets = _targets(row)
        self.assertEqual("Custom", row["source"])
        self.assertEqual("deployifnotexists", targets["foundry-eu"]["effect"])
        self.assertEqual("RULE_OUT", targets["foundry-us"]["result"])
        self.assertIn("resourceLocationList", targets["foundry-us"]["reasons"][0])

    def test_same_named_key_policies_target_different_services(self):
        definitions = [
            _definition(ACCOUNT_KEYS_DINE, "1.0.0", {"field": "type", "equals": ACCOUNTS}, effects=("DeployIfNotExists", "Disabled"), default="DeployIfNotExists"),
            _definition(SEARCH_KEYS_DINE, "1.0.0", {"field": "type", "equals": SEARCH}, effects=("DeployIfNotExists", "Disabled"), default="DeployIfNotExists"),
        ]
        inventory = [_resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices"), _resource("search-a", SEARCH, SUB_A)]
        register = _register([], definitions, inventory, subscriptions=(SUB_A,))
        accounts = _row(register, ACCOUNT_KEYS_DINE)
        search = _row(register, SEARCH_KEYS_DINE)
        self.assertEqual(["microsoft.cognitiveservices/accounts"], accounts["target_types"])
        self.assertEqual(["microsoft.search/searchservices"], search["target_types"])
        self.assertEqual({"Sub 1", "foundry-a"}, set(_targets(accounts)))
        self.assertEqual({"Sub 1", "search-a"}, set(_targets(search)))
        self.assertEqual("NOT_ASSIGNED", accounts["assigned_status"])
        self.assertEqual("FOUND", accounts["definition_status"])

    def test_compliance_records_attach_to_one_policy_or_say_why_not(self):
        scope = f"/subscriptions/{SUB_A}"
        keys = _definition(LOCAL_AUTH, "1.1.0", {"field": "type", "equals": ACCOUNTS})
        initiative = {
            "id": _definition_id("baseline", scope).replace("policyDefinitions", "policySetDefinitions"),
            "type": "Microsoft.Authorization/policySetDefinitions",
            "properties": {
                "displayName": "Baseline",
                "policyType": "Custom",
                "policyDefinitions": [
                    {"policyDefinitionId": NETWORK_DEFINITION["id"], "policyDefinitionReferenceId": "NetworkAccess"},
                    {"policyDefinitionId": keys["id"], "policyDefinitionReferenceId": "KeyAccess"},
                    {"policyDefinitionId": NETWORK_DEFINITION["id"], "policyDefinitionReferenceId": "DUP"},
                    {"policyDefinitionId": NETWORK_DEFINITION["id"], "policyDefinitionReferenceId": "dup"},
                ],
            },
        }
        assignment = _assignment("baseline", initiative, scope, "Audit")
        resources = [
            _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices"),
            _resource("foundry-b", ACCOUNTS, SUB_A, kind="AIServices"),
            _resource("foundry-c", ACCOUNTS, SUB_A, kind="AIServices"),
            _resource("search-a", SEARCH, SUB_A),
        ]

        def state(resource_id, reference, definition=NETWORK_DEFINITION, subscription=SUB_A, assignment_id=None):
            return {
                "subscriptionId": subscription,
                "resourceId": resource_id,
                "policyAssignmentId": assignment_id or assignment["id"],
                "policyDefinitionId": definition["id"],
                "policySetDefinitionId": initiative["id"],
                "policyDefinitionReferenceId": reference,
                "complianceState": "NonCompliant",
            }

        states = [state(item["id"], "networkaccess") for item in resources]
        states += [
            state(resources[0]["id"], "keyaccess", keys),
            state(resources[0]["id"], "dup"),
            state(resources[0]["id"], "networkaccess", subscription=SUB_B),
            state(resources[0]["id"], "networkaccess", assignment_id=f"{scope}/providers/Microsoft.Authorization/policyAssignments/gone"),
        ]
        register = _register([assignment], [NETWORK_DEFINITION, keys, initiative], resources, subscriptions=(SUB_A,), states=states)
        network = _row(register, NETWORK)
        self.assertEqual(
            ["foundry-a", "foundry-a", "foundry-b", "foundry-c", "search-a"],
            sorted(record["resource_name"] for record in network["states"]["records"]),
        )
        # "dup" could come from either member: it stays on this policy without being given to one of them.
        self.assertEqual(
            [["DUP", "dup"]],
            [record["members"] for record in network["states"]["records"] if "members" in record],
        )
        self.assertEqual(1, len(_row(register, LOCAL_AUTH)["states"]["records"]))
        reasons = sorted(item["reason"] for item in register["unlinked_states"])
        self.assertEqual(2, len(reasons))
        self.assertTrue(any("subscription ID doesn't match" in reason for reason in reasons))
        self.assertTrue(any("isn't among the assignments" in reason for reason in reasons))
        self.assertEqual(register["counts"]["states_linked"] + register["counts"]["states_unlinked"], len(states))
        self.assertTrue(policy_register_rows_csv(register))


def _state(assignment, definition, resource_id, state="NonCompliant", subscription=SUB_A):
    return {
        "subscriptionId": subscription,
        "resourceId": resource_id,
        "policyAssignmentId": assignment["id"],
        "policyDefinitionId": definition["id"],
        "complianceState": state,
    }


def _deployment(account, name="chat"):
    return {
        "id": f"{account['id']}/deployments/{name}",
        "name": name,
        "properties": {"model": {"format": "OpenAI", "name": "gpt-4o", "version": "2024-08-06"}},
        "sku": {"name": "Standard"},
    }


class PolicyEvidenceTests(unittest.TestCase):
    def test_a_policy_nobody_assigned_is_not_assigned_even_when_its_version_is_unknown(self):
        search = _resource("search-one", SEARCH, SUB_A)
        account = _resource("foundry-one", ACCOUNTS, SUB_A, kind="AIServices")
        register = _register([], [], [account, search], subscriptions=(SUB_A,))

        row = _row(register, PRIVATE_LINK_AUDIT)
        self.assertEqual("NOT_ASSIGNED", row["assigned_status"])
        target = _targets(row)["search-one"]
        self.assertEqual("NOT_APPLIED", target["result"])
        self.assertEqual("potential", target["applicability"])
        self.assertEqual("Not applied, if the policy covers it", target["label"])
        self.assertIn("this scan didn't read its definition", target["reasons"][0])
        self.assertNotIn("saved report", " ".join(line["text"] for line in row["action"]))
        self.assertEqual("NOT_APPLIED", _targets(row)["foundry-one"]["result"])
        self.assertNotEqual("potential", _targets(row)["foundry-one"].get("applicability"))

    def test_nothing_is_claimed_where_no_assignment_or_exemption_read_completed(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"])
        silent = [("Azure Policy Assignments", SUB_A), ("Azure Policy Exemptions", SUB_A)]
        register = _register([root], [NETWORK_DEFINITION], [], skip=silent)

        network = _targets(_row(register, NETWORK))
        self.assertEqual("deny", network["Sub 2"]["effect"])
        self.assertEqual("UNVERIFIED", network["Sub 1"]["result"])
        self.assertIn("exemptions", network["Sub 1"]["hints"])

        keys = _row(register, LOCAL_AUTH)
        self.assertEqual("NOT_VERIFIED", keys["assigned_status"])
        self.assertEqual("NOT_APPLIED", _targets(keys)["Sub 2"]["result"])
        self.assertIn("no completed policy assignment list", _targets(keys)["Sub 1"]["reasons"][0])
        self.assertTrue(any("Sub 1 weren't read completely" in item for item in register["limitations"]))

    def test_a_partial_compliance_read_is_never_shown_as_clean(self):
        definition = _definition(PRIVATE_LINK_AUDIT, "1.0.0", PRIVATE_LINK_RULE, effects=("Audit", "Disabled"))
        assignment = _assignment("private-link", definition, f"/subscriptions/{SUB_A}", "Audit")
        inventory = [_resource(f"foundry-{index}", ACCOUNTS, SUB_A, kind="AIServices") for index in range(3)]
        states = [_state(assignment, definition, item["id"], "Compliant") for item in inventory]

        complete = _register([assignment], [definition], inventory, subscriptions=(SUB_A,), states=states)
        self.assertEqual("CONFIGURED", _row(complete, PRIVATE_LINK_AUDIT)["band"])
        self.assertEqual("complete", complete["counts"]["states_read"])

        stopped = {
            "component": "Azure Policy States",
            "scope": SUB_A,
            "complete": False,
            "item_count": 3,
            "error": "Page 2 failed",
        }
        partial = _register(
            [assignment], [definition], inventory, subscriptions=(SUB_A,), states=states,
            skip=[("Azure Policy States", SUB_A)], extra_sources=[stopped],
        )
        row = _row(partial, PRIVATE_LINK_AUDIT)
        self.assertEqual("partial", row["states"]["status"])
        self.assertEqual({"Compliant": 3}, row["states"]["counts"])
        self.assertEqual("VERIFY_DECIDE", row["band"])
        self.assertEqual(("partial", 3), (partial["counts"]["states_read"], partial["counts"]["states_returned"]))
        self.assertTrue(any("didn't complete" in line["text"] for line in row["action"]))
        self.assertTrue(any("compliance read didn't complete" in item for item in partial["limitations"]))

    def test_records_for_another_type_scope_or_an_unlisted_resource_stay_unattached_with_the_reason(self):
        scope = f"/subscriptions/{SUB_A}"
        network = _assignment("network", NETWORK_DEFINITION, scope, not_scopes=[f"{scope}/resourceGroups/rg-lab"])
        keys_definition = _definition(LOCAL_AUTH, "1.1.0", {"field": "type", "equals": ACCOUNTS})
        keys = _assignment("keys", keys_definition, f"{scope}/resourceGroups/rg-ai")
        foundry = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        other = _resource("foundry-z", ACCOUNTS, SUB_A, "rg-other", kind="AIServices")
        lab = _resource("foundry-lab", ACCOUNTS, SUB_A, "rg-lab", kind="AIServices")
        gone = _resource("foundry-gone", ACCOUNTS, SUB_A, kind="AIServices")
        elsewhere = _resource("foundry-b", ACCOUNTS, SUB_B, kind="AIServices")
        states = [
            _state(network, NETWORK_DEFINITION, foundry["id"]),
            _state(network, NETWORK_DEFINITION, foundry["id"] + "/projects/proj"),
            _state(network, NETWORK_DEFINITION, lab["id"]),
            _state(network, NETWORK_DEFINITION, gone["id"]),
            _state(network, NETWORK_DEFINITION, elsewhere["id"], subscription=SUB_B),
            _state(keys, keys_definition, other["id"]),
        ]
        inventory_read = {"component": "AI Resource Inventory", "scope": SUB_A, "complete": True, "item_count": 3}
        register = _register(
            [network, keys], [NETWORK_DEFINITION, keys_definition], [foundry, other, lab],
            subscriptions=(SUB_A,), states=states, extra_sources=[inventory_read],
        )
        self.assertEqual(["foundry-a"], [record["resource_name"] for record in _row(register, NETWORK)["states"]["records"]])
        self.assertEqual([], _row(register, LOCAL_AUTH)["states"]["records"])
        reasons = {item["resource_name"]: item["reason"] for item in register["unlinked_states"]}
        self.assertIn("microsoft.cognitiveservices/accounts/projects", reasons["proj"])
        self.assertIn("excluded from its assignment", reasons["foundry-lab"])
        self.assertIn("isn't in this report's inventory", reasons["foundry-gone"])
        self.assertIn("didn't assess", reasons["foundry-b"])
        self.assertIn("outside its assignment's scope", reasons["foundry-z"])
        self.assertEqual((1, 5), (register["counts"]["states_linked"], register["counts"]["states_unlinked"]))

        # Without a completed inventory read, a record for an unlisted resource isn't ruled out.
        register = _register(
            [network], [NETWORK_DEFINITION], [foundry], subscriptions=(SUB_A,), states=[states[3]], skip=[("AI Resource Inventory", SUB_A)],
        )
        self.assertEqual(["foundry-gone"], [record["resource_name"] for record in _row(register, NETWORK)["states"]["records"]])

    def test_inventory_completeness_is_judged_for_each_subscription_batch(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"])
        listed = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        gone = _resource("foundry-gone", ACCOUNTS, SUB_A, kind="AIServices")
        unseen = _resource("foundry-unseen", ACCOUNTS, SUB_B, kind="AIServices")
        both = f"{SUB_A},{SUB_B}"
        batches = [
            {"component": "AI Resource Inventory", "scope": SUB_A, "method": "POST", "complete": True, "item_count": 1, "page_count": 1},
            {
                "component": "AI Resource Inventory", "scope": SUB_B, "method": "POST", "complete": False, "item_count": 2, "page_count": 1,
                "error": "Resource Graph page 2 failed after preserving 2 earlier item(s): server error",
            },
        ]
        stopped = {"component": "AI Resource Inventory", "scope": SUB_B, "error_code": "RESOURCE_GRAPH_PAGE_FAILED", "http_status": 500}
        states = [_state(root, NETWORK_DEFINITION, gone["id"]), _state(root, NETWORK_DEFINITION, unseen["id"], subscription=SUB_B)]
        register = _register(
            [root], [NETWORK_DEFINITION], [listed], states=states, skip=[("AI Resource Inventory", both)], extra_sources=batches, gaps=[stopped],
        )

        row = _row(register, NETWORK)
        self.assertEqual([("Sub 2", "partial")], [(item["name"], item["state"]) for item in row["coverage"]["unlisted_subscriptions"]])
        self.assertEqual(["foundry-unseen"], [record["resource_name"] for record in row["states"]["records"]])
        self.assertEqual(["foundry-gone"], [item["resource_name"] for item in register["unlinked_states"]])
        self.assertTrue(any("inventory read for this subscription stopped partway" in line["text"] for line in row["missing"]))
        self.assertTrue(any(line["text"].startswith("Run AIxSec again so the AI resource inventory") for line in row["action"]))
        self.assertNotEqual("CONFIGURED", row["band"])
        self.assertTrue(any("Sub 2 stopped partway" in item for item in register["limitations"]))

        # A read refused before any page is a permission gap, not a paging failure.
        refused = [batches[0], {**batches[1], "item_count": 0, "error": "AuthorizationFailed"}]
        register = _register(
            [root], [NETWORK_DEFINITION], [listed], skip=[("AI Resource Inventory", both)], extra_sources=refused,
            gaps=[{**stopped, "error_code": "AuthorizationFailed", "http_status": 403}],
        )
        row = _row(register, NETWORK)
        self.assertEqual("denied", row["coverage"]["unlisted_subscriptions"][0]["state"])
        self.assertTrue(any(line["text"].startswith("Grant Reader") for line in row["action"]))

    def test_a_deployment_list_that_stopped_partway_keeps_its_deployments_but_is_never_complete(self):
        definition = _definition(
            MODEL_ELIGIBILITY,
            "1.0.1",
            {"field": "type", "equals": DEPLOYMENTS},
            default="Deny",
            parameters={
                "onlyAllowDirectFromAzure": {"type": "Boolean", "defaultValue": False},
                "denyPreviewModels": {"type": "Boolean", "defaultValue": False},
            },
        )
        assignment = _assignment(
            "models", definition, f"/subscriptions/{SUB_A}", parameters={"onlyAllowDirectFromAzure": {"value": True}, "denyPreviewModels": {"value": True}},
        )
        stopped = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        refused = _resource("foundry-b", ACCOUNTS, SUB_A, kind="OpenAI")
        unrecorded = _resource("foundry-c", ACCOUNTS, SUB_A, kind="AIServices")
        listed = _resource("foundry-d", ACCOUNTS, SUB_A, kind="AIServices")
        deployments = {
            stopped["id"].lower(): [_deployment(stopped)],
            refused["id"].lower(): None,
            listed["id"].lower(): [_deployment(listed)],
        }
        reads = [
            {
                "component": "AI Model Deployments", "scope": stopped["id"], "method": "GET", "complete": False, "item_count": 1, "page_count": 1,
                "error": "Page 2 failed after preserving 1 earlier item(s): timeout",
            },
            {"component": "AI Model Deployments", "scope": refused["id"], "method": "GET", "complete": False, "item_count": 0, "page_count": 1, "error": "AuthorizationFailed"},
        ]
        gaps = [
            {"component": "AI Model Deployments", "scope": stopped["id"], "error_code": "PAGINATION_REQUEST_FAILED", "http_status": 504},
            {"component": "AI Model Deployments", "scope": refused["id"], "error_code": "AuthorizationFailed", "http_status": 403},
        ]
        states = [
            _state(assignment, definition, f"{stopped['id']}/deployments/later"),
            _state(assignment, definition, f"{listed['id']}/deployments/removed"),
        ]
        register = _register(
            [assignment], [definition], [stopped, refused, unrecorded, listed], subscriptions=(SUB_A,), deployments=deployments,
            states=states, skip=[("AI Model Deployments", stopped["id"].lower())], extra_sources=reads, gaps=gaps,
        )

        row = _row(register, MODEL_ELIGIBILITY)
        self.assertIn("foundry-a/chat", _targets(row))
        self.assertIn("foundry-d/chat", _targets(row))
        self.assertEqual(
            {"foundry-a": ("partial", 1), "foundry-b": ("denied", 0), "foundry-c": ("unknown", 0)},
            {item["name"]: (item["state"], item["listed"]) for item in row["coverage"]["unread_accounts"]},
        )
        self.assertEqual(["later"], [record["resource_name"] for record in row["states"]["records"]])
        self.assertEqual(["removed"], [item["resource_name"] for item in register["unlinked_states"]])
        texts = [line["text"] for line in row["action"]]
        self.assertTrue(any(text.startswith("Grant Microsoft.CognitiveServices/accounts/deployments/read") for text in texts))
        self.assertTrue(any(text.startswith("Run AIxSec again so the model deployment lists") for text in texts))
        self.assertNotEqual("CONFIGURED", row["band"])
        self.assertTrue(any("Model deployment reads didn't complete for foundry-a, foundry-b, foundry-c" in item for item in register["limitations"]))

    def test_custom_rules_with_capitalised_keywords_name_the_resources_their_records_are_for(self):
        scope = f"/subscriptions/{SUB_A}"
        capacity = _definition(
            "capacity-tier",
            "1.0.0",
            {"AllOf": [{"field": "type", "equals": DEPLOYMENTS}, {"field": f"{DEPLOYMENTS}/sku.name", "equals": "GlobalStandard"}]},
            effects=("Deny", "Disabled"), default="Deny", scope=scope, policy_type="Custom",
        )
        keys = _definition(
            "keys-off",
            "1.0.0",
            {
                "allof": [
                    {"field": "type", "equals": ACCOUNTS},
                    {"field": f"{ACCOUNTS}/disableLocalAuth", "notequals": True},
                    {"not": {"AnyOf": [{"field": "tags['keep-keys']", "equals": "true"}, {"value": "[resourceGroup().tags['keep-keys']]", "equals": "true"}]}},
                    {"AnyOf": [{"field": "kind", "equals": "AIServices"}, {"field": "kind", "equals": "OpenAI"}]},
                ]
            },
            effects=("Audit", "Deny", "Modify"), default="Modify", scope=scope, policy_type="Custom",
        )
        foundry = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        speech = _resource("speech-a", ACCOUNTS, SUB_A, kind="SpeechServices")
        deny = _assignment("capacity", capacity, scope)
        modify = _assignment("keys-off", keys, scope, "Modify")
        deployment = f"{foundry['id']}/deployments/chat"
        register = _register(
            [deny, modify], [capacity, keys], [foundry, speech], subscriptions=(SUB_A,),
            deployments={foundry["id"].lower(): [_deployment(foundry)]},
            states=[_state(deny, capacity, deployment), _state(modify, keys, foundry["id"], "Compliant")],
        )

        capacity_row = _row(register, "capacity-tier", scope)
        self.assertEqual([DEPLOYMENTS.lower()], capacity_row["target_types"])
        self.assertEqual(("APPLIED", "deny"), (_targets(capacity_row)["foundry-a/chat"]["result"], _targets(capacity_row)["foundry-a/chat"]["effect"]))
        keys_row = _row(register, "keys-off", scope)
        self.assertEqual([ACCOUNTS.lower()], keys_row["target_types"])
        targets = _targets(keys_row)
        # The not around the tag and resource group conditions doesn't take the account out of scope.
        self.assertEqual(("APPLIED", "modify"), (targets["foundry-a"]["result"], targets["foundry-a"]["effect"]))
        self.assertNotIn("speech-a", targets)
        for row in (capacity_row, keys_row):
            covered = {item["id"].lower() for item in row["coverage"]["resources"]}
            self.assertTrue(row["states"]["records"])
            self.assertTrue(all(record["resource_id"].lower() in covered for record in row["states"]["records"]), row["name"])
        self.assertEqual(0, register["counts"]["states_unlinked"])

    def test_effect_labels_guardrails_and_summaries_come_from_the_rule_itself(self):
        scope = f"/subscriptions/{SUB_A}"
        workspaces = "Microsoft.MachineLearningServices/workspaces"

        def fixed(guid, rule, effect):
            definition = _definition(guid, "1.0.0", rule, scope=scope, policy_type="Custom")
            definition["properties"]["parameters"] = {}
            definition["properties"]["policyRule"]["then"] = {"effect": effect}
            return definition

        diagnostics = fixed("ws-diagnostics", {"allOf": [{"field": "type", "equals": SEARCH}]}, "AuditIfNotExists")
        workspace_dine = fixed(
            "ws-private",
            {"allOf": [{"field": "type", "equals": workspaces}, {"field": f"{workspaces}/publicNetworkAccess", "notEquals": "Disabled"}]},
            "DeployIfNotExists",
        )
        sku = fixed("deployment-sku", {"AllOf": [{"field": "type", "equals": DEPLOYMENTS}, {"field": f"{DEPLOYMENTS}/sku.name", "equals": "GlobalStandard"}]}, "Deny")
        model = fixed("deployment-model", {"allOf": [{"field": "type", "equals": DEPLOYMENTS}, {"field": f"{DEPLOYMENTS}/model.name", "notIn": ["gpt-4o"]}]}, "Deny")
        tied = _definition("tied", "1.0.0", {"field": "type", "equals": SEARCH}, effects=("Modify", "DeployIfNotExists", "Disabled"), default="Modify", scope=scope, policy_type="Custom")
        unknown = fixed("expression", {"field": "type", "equals": SEARCH}, "[if(equals(1, 1), 'Audit', 'Deny')]")
        definitions = [diagnostics, workspace_dine, sku, model, tied, unknown]
        register = _register(
            [_assignment(item["name"], item, scope) for item in definitions],
            definitions, [_resource("search-a", SEARCH, SUB_A)], subscriptions=(SUB_A,),
            extra_sources=[{"component": "Azure Policy Definitions", "scope": item["id"], "complete": True, "item_count": 1} for item in definitions],
        )

        row = _row(register, "ws-diagnostics", scope)
        self.assertEqual("AuditIfNotExists", row["strongest_effect"])
        self.assertTrue(row["verify"].endswith("each should show AuditIfNotExists."))
        self.assertEqual("Modify or DeployIfNotExists", _row(register, "tied", scope)["strongest_effect"])
        self.assertTrue(_row(register, "expression", scope)["strongest_effect"].startswith("Not known"))

        self.assertEqual("capacity", _row(register, "deployment-sku", scope)["guardrail"])
        self.assertEqual("model", _row(register, "deployment-model", scope)["guardrail"])

        row = _row(register, "ws-private", scope)
        self.assertEqual("VERIFY_DECIDE", row["band"])
        self.assertIn("applies only where its conditions match", row["outcome"])
        self.assertIn("no matching resources now", row["outcome"])
        self.assertEqual(["Applicability"], [line["label"] for line in row["missing"]])
        self.assertFalse(any(line["text"].startswith("Keep the assignments") for line in row["action"]))

    def test_a_compliance_result_from_the_deciding_assignment_proves_the_rule_applies_to_that_resource(self):
        scope = f"/subscriptions/{SUB_A}"
        rule = {"allOf": [{"field": "type", "equals": SEARCH}, {"field": f"{SEARCH}/publicNetworkAccess", "notEquals": "Disabled"}]}
        definition = _definition("search-diagnostics", "1.0.0", rule, effects=("DeployIfNotExists", "AuditIfNotExists", "Disabled"), default="DeployIfNotExists", scope=scope, policy_type="Custom")
        deploy = _assignment("diagnostics-deploy", definition, scope, "DeployIfNotExists")
        audit = _assignment("diagnostics-audit", definition, scope, "AuditIfNotExists")
        first, second = _resource("search-1", SEARCH, SUB_A), _resource("search-2", SEARCH, SUB_A)
        register = _register(
            [deploy, audit], [definition], [first, second], subscriptions=(SUB_A,),
            # The audit assignment's result for search-2 says nothing about the deploy assignment's parameters there.
            states=[_state(deploy, definition, first["id"], "Compliant"), _state(audit, definition, second["id"], "NonCompliant")],
            extra_sources=[{"component": "Azure Policy Definitions", "scope": definition["id"], "complete": True, "item_count": 1}],
        )

        row = _row(register, "search-diagnostics", scope)
        targets = _targets(row)
        self.assertEqual(2, register["counts"]["states_linked"])
        self.assertEqual(("proven", "DeployIfNotExists"), (targets["search-1"]["applicability"], targets["search-1"]["label"]))
        self.assertTrue(any("compliance result" in note for note in targets["search-1"]["notes"]))
        self.assertEqual(("potential", "DeployIfNotExists where its conditions match"), (targets["search-2"]["applicability"], targets["search-2"]["label"]))
        applicability = next(line["text"] for line in row["missing"] if line.get("label") == "Applicability")
        self.assertIn("search-2", applicability)
        self.assertNotIn("search-1", applicability)

    def test_model_parameters_are_read_only_for_the_built_in_model_policy_itself(self):
        rule = {"field": "type", "equals": DEPLOYMENTS}
        no_restrictions = {"onlyAllowDirectFromAzure": {"value": False}, "denyPreviewModels": {"value": False}}
        model_parameters = {
            "onlyAllowDirectFromAzure": {"type": "Boolean", "defaultValue": False},
            "denyPreviewModels": {"type": "Boolean", "defaultValue": False},
        }
        foundry = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        deployments = {foundry["id"].lower(): [_deployment(foundry)]}
        scope = f"/subscriptions/{SUB_A}"

        custom = _definition(MODEL_ELIGIBILITY, "1.0.1", rule, default="Deny", parameters=model_parameters, scope=scope, policy_type="Custom")
        assignment = _assignment("custom-models", custom, scope, parameters=no_restrictions)
        row = _row(_register([assignment], [custom], [foundry], subscriptions=(SUB_A,), deployments=deployments), MODEL_ELIGIBILITY, scope)
        self.assertEqual("deny", _targets(row)["foundry-a/chat"]["effect"])

        future = _definition(MODEL_ELIGIBILITY, "9.0.0", rule, default="Deny", parameters=model_parameters)
        assignment = _assignment("models", future, scope, parameters=no_restrictions)
        target = _targets(_row(_register([assignment], [future], [foundry], subscriptions=(SUB_A,), deployments=deployments), MODEL_ELIGIBILITY))["foundry-a/chat"]
        self.assertEqual("UNVERIFIED", target["result"])
        self.assertIn("version", target["hints"])

    def test_resources_already_non_compliant_under_deny_get_their_own_action(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}"])
        foundry = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        row = _row(
            _register([root], [NETWORK_DEFINITION], [foundry], subscriptions=(SUB_A,), states=[_state(root, NETWORK_DEFINITION, foundry["id"])]),
            NETWORK,
        )
        self.assertEqual("Deny everywhere in scope", row["outcome"])
        self.assertTrue(any(line["text"].startswith("Correct foundry-a") for line in row["action"]))
        self.assertFalse(any(line["text"].startswith("Keep the assignments") for line in row["action"]))
        self.assertEqual(["compliance"], row["gap"]["kinds"])


class PolicyGapTests(unittest.TestCase):
    """Which assigned policies the report lists as having a gap, and, separately, which resources each gap impacts."""

    def test_a_report_only_assignment_of_a_control_that_can_deny_is_a_gap_even_with_nothing_to_impact(self):
        audit = _assignment("root-network", NETWORK_DEFINITION, ROOT, "Audit", observed=[f"/subscriptions/{SUB_A}"])
        row = _row(_register([audit], [NETWORK_DEFINITION], [], subscriptions=(SUB_A,)), NETWORK)
        gap = row["gap"]
        self.assertEqual(("GAP", ["enforcement"]), (gap["status"], gap["kinds"]))
        self.assertEqual("report-only", gap["items"][0]["code"])
        self.assertIn("to Deny", gap["items"][0]["action"])
        self.assertEqual(("none", "No impacted resources"), (gap["impact"]["status"], gap["impact"]["label"]))
        self.assertEqual(("network", "Network access & private connectivity"), (row["family"], row["family_label"]))

        # A definition that can only report has nothing stronger to switch to, so Audit alone isn't a gap.
        private_link = _definition(PRIVATE_LINK_AUDIT, "1.0.0", PRIVATE_LINK_RULE, effects=("Audit", "Disabled"))
        only = _assignment("private-link", private_link, ROOT, "Audit", observed=[f"/subscriptions/{SUB_A}"])
        register = _register([only], [private_link], [], subscriptions=(SUB_A,))
        self.assertEqual("NONE", _row(register, PRIVATE_LINK_AUDIT)["gap"]["status"])
        self.assertEqual(1, register["counts"]["gaps"]["assigned_no_gap"])

    def test_the_fix_for_an_initiative_member_names_the_initiative_parameter_an_assignment_sets(self):
        keys = _definition(LOCAL_AUTH, "1.1.0", {"field": "type", "equals": ACCOUNTS})
        initiative = {
            "id": _definition_id("baseline").replace("policyDefinitions", "policySetDefinitions"),
            "type": "Microsoft.Authorization/policySetDefinitions",
            "properties": {
                "displayName": "Baseline",
                "policyType": "Custom",
                "parameters": {"networkAccessEffect": {"type": "String", "defaultValue": "Audit"}},
                "policyDefinitions": [
                    {
                        "policyDefinitionId": NETWORK_DEFINITION["id"],
                        "policyDefinitionReferenceId": "NetworkAccess",
                        "parameters": {"effect": {"value": "[parameters('networkAccessEffect')]"}},
                    },
                    {"policyDefinitionId": keys["id"], "policyDefinitionReferenceId": "KeyAccess", "parameters": {"effect": {"value": "Audit"}}},
                ],
            },
        }
        assignment = _assignment("baseline", initiative, ROOT, "Audit", observed=[f"/subscriptions/{SUB_A}"])
        register = _register([assignment], [NETWORK_DEFINITION, keys, initiative], [], subscriptions=(SUB_A,))
        network = _row(register, NETWORK)["gap"]["items"][0]["action"]
        self.assertIn("parameter networkAccessEffect of initiative “Baseline”", network)
        self.assertNotIn("parameter effect", network)
        # The member fixes its own effect, so only an override on the assignment can change it.
        fixed = _row(register, LOCAL_AUTH)["gap"]["items"][0]["action"]
        self.assertIn("Add a policyEffect override with value Deny to “baseline”", fixed)
        self.assertIn("for member KeyAccess", fixed)
        self.assertNotIn("Set the parameter", fixed)

    def test_impact_names_only_resources_reported_non_compliant_or_left_uncovered(self):
        audit = _assignment("root-network", NETWORK_DEFINITION, ROOT, "Audit", observed=[f"/subscriptions/{SUB_A}"])
        good = _resource("foundry-good", ACCOUNTS, SUB_A, kind="AIServices")
        open_ = _resource("foundry-open", ACCOUNTS, SUB_A, kind="AIServices")
        register = _register(
            [audit], [NETWORK_DEFINITION], [good, open_], subscriptions=(SUB_A,),
            states=[_state(audit, NETWORK_DEFINITION, good["id"], "Compliant"), _state(audit, NETWORK_DEFINITION, open_["id"])],
        )
        gap = _row(register, NETWORK)["gap"]
        self.assertEqual(["enforcement", "compliance"], gap["kinds"])
        self.assertEqual("Enforcement & compliance gaps", gap["label"])
        self.assertEqual(["foundry-open"], [item["name"] for item in gap["impact"]["resources"]])
        self.assertEqual("noncompliant", gap["impact"]["resources"][0]["reasons"][0]["kind"])
        self.assertIn("1 compliant", gap["impact"]["note"])
        counts = register["counts"]["gaps"]
        self.assertEqual(
            (1, {"enforcement": 1, "coverage": 0, "compliance": 1}, 1, 1),
            (counts["policies"], counts["by_kind"], counts["impacted_resources"], counts["noncompliant_records"]),
        )
        csv = policy_register_rows_csv(register)[0]
        self.assertEqual("Enforcement & compliance gaps", csv["gap"])
        self.assertTrue(csv["impact"].startswith("1 impacted resource: foundry-open"))
        self.assertIn("to Deny", csv["fix"])

    def test_disabled_and_not_enforced_assignments_are_gaps_only_when_they_switch_something_off(self):
        private_link = _definition(PRIVATE_LINK_AUDIT, "1.0.0", PRIVATE_LINK_RULE, effects=("Audit", "Disabled"))
        scope = f"/subscriptions/{SUB_A}"

        def gap(assignment, definition, guid):
            return _row(_register([assignment], [definition], [], subscriptions=(SUB_A,)), guid)["gap"]

        disabled = gap(_assignment("link-off", private_link, scope, "Disabled"), private_link, PRIVATE_LINK_AUDIT)
        self.assertEqual(["disabled"], [item["code"] for item in disabled["items"]])
        self.assertIn("to Audit", disabled["items"][0]["action"])
        paused = gap(_assignment("deny-paused", NETWORK_DEFINITION, scope, "Deny", mode="DoNotEnforce"), NETWORK_DEFINITION, NETWORK)
        self.assertEqual(["donotenforce"], [item["code"] for item in paused["items"]])
        self.assertIn("enforcement mode", paused["items"][0]["action"])
        # DoNotEnforce on an effect that only reports still reports: nothing is switched off.
        reporting = gap(_assignment("audit-paused", private_link, scope, "Audit", mode="DoNotEnforce"), private_link, PRIVATE_LINK_AUDIT)
        self.assertEqual("NONE", reporting["status"])

    def test_coverage_gaps_name_each_subscription_and_area_no_assignment_reaches(self):
        only_a = _assignment("sub-a-network", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}")
        covered = _resource("foundry-a", ACCOUNTS, SUB_A, kind="AIServices")
        search_b = _resource("search-b", SEARCH, SUB_B)
        compliant = [_state(only_a, NETWORK_DEFINITION, covered["id"], "Compliant")]
        gap = _row(_register([only_a], [NETWORK_DEFINITION], [covered, search_b], states=compliant), NETWORK)["gap"]
        self.assertEqual(["coverage"], gap["kinds"])
        self.assertEqual([("not_applied", ["Sub 2"])], [(item["code"], [s["name"] for s in item["subscriptions"]]) for item in gap["items"]])
        self.assertEqual(["search-b"], [item["name"] for item in gap["impact"]["resources"]])
        self.assertEqual("not-covered", gap["impact"]["resources"][0]["reasons"][0]["kind"])
        # The same hole with nothing in it is still a gap from the policy's point of view, with no impact.
        empty = _row(_register([only_a], [NETWORK_DEFINITION], [covered], states=compliant), NETWORK)["gap"]
        self.assertEqual(("GAP", "none"), (empty["status"], empty["impact"]["status"]))

        lab = f"/subscriptions/{SUB_B}/resourceGroups/rg-lab"
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"], not_scopes=[lab])
        lab_search = _resource("search-lab", SEARCH, SUB_B, "rg-lab")
        alone = _row(_register([root], [NETWORK_DEFINITION], [lab_search]), NETWORK)["gap"]
        self.assertEqual(["notscope"], [item["code"] for item in alone["items"]])
        self.assertIn("rg-lab", alone["items"][0]["text"])
        self.assertEqual(["search-lab"], [item["name"] for item in alone["impact"]["resources"]])
        # A child assignment that covers the excluded resource group closes the hole.
        filled = _row(_register([root, _assignment("lab-network", NETWORK_DEFINITION, lab)], [NETWORK_DEFINITION], [lab_search]), NETWORK)["gap"]
        self.assertEqual("NONE", filled["status"])

    def test_a_waiver_leaves_a_coverage_gap_but_a_mitigated_exemption_does_not(self):
        root = _assignment("root-network", NETWORK_DEFINITION, ROOT, observed=[f"/subscriptions/{SUB_A}"])
        for category, expected in (("Waiver", "GAP"), ("Mitigated", "NONE")):
            exemption = {
                "id": f"/subscriptions/{SUB_A}/providers/Microsoft.Authorization/policyExemptions/network-{category}",
                "properties": {"policyAssignmentId": root["id"], "exemptionCategory": category},
                "observedAtScopes": [f"/subscriptions/{SUB_A}"],
            }
            gap = _row(_register([root], [NETWORK_DEFINITION], [], subscriptions=(SUB_A,), exemptions=[exemption]), NETWORK)["gap"]
            self.assertEqual(expected, gap["status"], category)
            if expected == "GAP":
                self.assertEqual(["exempt"], [item["code"] for item in gap["items"]])

    def test_unsettled_reads_and_conditions_a_rule_may_leave_out_are_not_gaps(self):
        only_a = _assignment("sub-a-network", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}")
        register = _register([only_a], [NETWORK_DEFINITION], [], skip=[("Azure Policy Assignments", SUB_B)])
        gap = _row(register, NETWORK)["gap"]
        self.assertEqual(("UNCERTAIN", []), (gap["status"], gap["items"]))
        self.assertTrue(any("Sub 2" in item for item in gap["uncertain"]))
        self.assertEqual(1, register["counts"]["gaps"]["assigned_uncertain"])

        scope = f"/subscriptions/{SUB_A}"
        keys = _definition(
            "keys-off", "1.0.0",
            {
                "allOf": [
                    {"field": "type", "equals": ACCOUNTS},
                    {"field": f"{ACCOUNTS}/disableLocalAuth", "notEquals": True},
                    {"not": {"anyOf": [{"field": "tags['keep-keys']", "equals": "true"}, {"value": "[resourceGroup().tags['keep-keys']]", "equals": "true"}]}},
                    {"anyOf": [{"field": "kind", "equals": "AIServices"}, {"field": "kind", "equals": "OpenAI"}]},
                ]
            },
            effects=("Audit", "Deny", "Disabled"), default="Deny", scope=scope, policy_type="Custom",
        )
        row = _row(_register([_assignment("keys-off", keys, scope)], [keys], [], subscriptions=(SUB_A,)), "keys-off", scope)
        self.assertEqual("PARTIAL", row["coverage"]["subscriptions"][0]["result"])
        self.assertEqual("NONE", row["gap"]["status"])

    def test_incomplete_reads_keep_reported_non_compliance_but_never_claim_no_impact(self):
        private_link = _definition(PRIVATE_LINK_AUDIT, "1.0.0", PRIVATE_LINK_RULE, effects=("Audit", "Disabled"))
        assignment = _assignment("private-link", private_link, f"/subscriptions/{SUB_A}", "Audit")
        first, second = (_resource(f"foundry-{index}", ACCOUNTS, SUB_A, kind="AIServices") for index in range(2))
        stopped = {"component": "Azure Policy States", "scope": SUB_A, "complete": False, "item_count": 1, "error": "Page 2 failed"}
        partial = {"skip": [("Azure Policy States", SUB_A)], "extra_sources": [stopped]}
        gap = _row(
            _register([assignment], [private_link], [first, second], subscriptions=(SUB_A,), states=[_state(assignment, private_link, first["id"])], **partial),
            PRIVATE_LINK_AUDIT,
        )["gap"]
        self.assertEqual(["compliance"], gap["kinds"])
        self.assertEqual(["foundry-0"], [item["name"] for item in gap["impact"]["resources"]])
        self.assertTrue(any(item.startswith("foundry-1") for item in gap["impact"]["unknown"]))

        audit = _assignment("root-network", NETWORK_DEFINITION, ROOT, "Audit", observed=[f"/subscriptions/{SUB_A}"])
        unknown = _row(_register([audit], [NETWORK_DEFINITION], [first], subscriptions=(SUB_A,), **partial), NETWORK)["gap"]
        self.assertEqual(("GAP", "unknown"), (unknown["status"], unknown["impact"]["status"]))
        unlisted = _row(_register([audit], [NETWORK_DEFINITION], [], subscriptions=(SUB_A,), skip=[("AI Resource Inventory", SUB_A)]), NETWORK)["gap"]
        self.assertEqual(("GAP", "unknown"), (unlisted["status"], unlisted["impact"]["status"]))

    def test_a_settled_resource_shows_its_own_gap_where_the_subscription_as_a_whole_is_not_settled(self):
        regional = _assignment(
            "network-by-region", NETWORK_DEFINITION, f"/subscriptions/{SUB_A}", "Audit",
            overrides=[{"kind": "policyEffect", "value": "Deny", "selectors": [{"kind": "resourceLocation", "in": ["westeurope"]}]}],
        )
        inventory = [
            _resource("foundry-eu", ACCOUNTS, SUB_A, kind="AIServices", location="westeurope"),
            _resource("foundry-us", ACCOUNTS, SUB_A, kind="AIServices", location="eastus"),
        ]
        row = _row(_register([regional], [NETWORK_DEFINITION], inventory, subscriptions=(SUB_A,)), NETWORK)
        self.assertEqual("UNVERIFIED", row["coverage"]["subscriptions"][0]["result"])
        gap = row["gap"]
        self.assertEqual(("GAP", ["enforcement"]), (gap["status"], gap["kinds"]))
        self.assertEqual([("report-only", "foundry-us")], [(item["code"], item["area"]) for item in gap["items"]])
        self.assertTrue(gap["uncertain"])
        # The gap is in how it's assigned there; that resource isn't reported non-compliant.
        self.assertFalse(any(reason["kind"] == "noncompliant" for item in gap["impact"]["resources"] for reason in item["reasons"]))
        self.assertEqual("unknown", gap["impact"]["status"])

    def test_resource_selectors_leave_a_hole_only_where_no_assignment_reaches(self):
        scope = f"/subscriptions/{SUB_A}"

        def gap(*selector_sets, effects=("Deny", "Deny"), definition=NETWORK_DEFINITION, guid=NETWORK):
            assignments = [
                _assignment(f"part-{index}", definition, scope, effect, selectors=[{"name": "s", "selectors": selectors}])
                for index, (selectors, effect) in enumerate(zip(selector_sets, effects))
            ]
            return _row(_register(assignments, [definition], [], subscriptions=(SUB_A,)), guid)["gap"]

        east = [{"kind": "resourceLocation", "in": ["eastus"]}]
        # Complementary selectors on two assignments reach every location between them.
        self.assertEqual("NONE", gap(east, [{"kind": "resourceLocation", "notIn": ["eastus"]}])["status"])
        # Leave westeurope to neither, and resources there are a confirmed hole.
        hole = gap(east, [{"kind": "resourceLocation", "notIn": ["eastus", "westeurope"]}])
        self.assertEqual(["coverage"], hole["kinds"])
        self.assertEqual({"selectors"}, {item["code"] for item in hole["items"]})
        # Covered, but only by Audit, outside the Deny's selectors: an enforcement gap, not a hole.
        weak = gap(east, [{"kind": "resourceLocation", "notIn": ["eastus"]}], effects=("Deny", "Audit"))
        self.assertEqual((["enforcement"], "report-only"), (weak["kinds"], weak["items"][0]["code"]))
        # A type selector that takes in every type the policy targets leaves nothing out ...
        keys = _definition(LOCAL_AUTH, "1.1.0", {"field": "type", "equals": ACCOUNTS})
        self.assertEqual("NONE", gap([{"kind": "resourceType", "in": [ACCOUNTS]}], definition=keys, guid=LOCAL_AUTH)["status"])
        # ... but one that leaves out Search services, which this policy also targets, leaves them uncovered.
        self.assertEqual(["coverage"], gap([{"kind": "resourceType", "in": [ACCOUNTS]}])["kinds"])
        # A selector that can't be evaluated is uncertain, never a hole.
        unknown = gap([{"kind": "resourceKind", "in": ["AIServices"]}])
        self.assertEqual("UNCERTAIN", unknown["status"])
        self.assertTrue(unknown["uncertain"])


AI_PLAN_AUDIT = "c2c0c6d8-007b-4a48-8d9b-3539bddd8e87"
CSPM_DEPLOY = "689f7782-ef2c-4270-a6d0-7664869076bd"
SENTINEL_CUSTOM = "a1b2c3d4-0000-4000-8000-000000000001"
WORKSPACE = f"/subscriptions/{SUB_A}/resourceGroups/rg-logs/providers/Microsoft.OperationalInsights/workspaces/law-ai"
WORKSPACE_ENTRA = f"/subscriptions/{SUB_A}/resourceGroups/rg-logs/providers/Microsoft.OperationalInsights/workspaces/law-entra"


def _plan_definition(guid, plan, effects, default, *, deploy=False, extra=None, scope="", policy_type="BuiltIn"):
    """A Defender for Cloud plan definition shaped like the Security Center built-ins."""
    condition = {"field": "Microsoft.Security/pricings/pricingTier", "equals": "Standard"}
    details = {
        "type": "Microsoft.Security/pricings",
        "name": plan,
        "existenceScope": "subscription",
        "existenceCondition": {"allOf": [condition, extra]} if extra else condition,
    }
    if deploy:
        details.update({
            "deploymentScope": "subscription",
            "roleDefinitionIds": ["/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"],
            "deployment": {"location": "westeurope", "properties": {"mode": "incremental", "template": {"resources": [
                {"type": "Microsoft.Security/pricings", "apiVersion": "2023-01-01", "name": plan, "properties": {"pricingTier": "Standard"}},
            ]}}},
        })
    return {
        "id": _definition_id(guid, scope),
        "name": guid,
        "type": "Microsoft.Authorization/policyDefinitions",
        "properties": {
            "displayName": f"Synthetic {plan} plan",
            "policyType": policy_type,
            "mode": "All",
            "version": "1.0.0",
            "parameters": {"effect": {"type": "String", "allowedValues": list(effects), "defaultValue": default}},
            "policyRule": {
                "if": {"field": "type", "equals": "Microsoft.Resources/subscriptions"},
                "then": {"effect": "[parameters('effect')]", "details": details},
            },
        },
    }


AI_PLAN_DEFINITION = _plan_definition(AI_PLAN_AUDIT, "AI", ("AuditIfNotExists", "Disabled"), "AuditIfNotExists")
CSPM_DEFINITION = _plan_definition(CSPM_DEPLOY, "CloudPosture", ("DeployIfNotExists", "Disabled"), "DeployIfNotExists", deploy=True)
SENTINEL_DEFINITION = {
    "id": _definition_id(SENTINEL_CUSTOM, ROOT),
    "name": SENTINEL_CUSTOM,
    "type": "Microsoft.Authorization/policyDefinitions",
    "properties": {
        "displayName": "Workspaces should be onboarded to Microsoft Sentinel",
        "policyType": "Custom",
        "mode": "Indexed",
        "parameters": {"effect": {"type": "String", "allowedValues": ["AuditIfNotExists", "Disabled"], "defaultValue": "AuditIfNotExists"}},
        "policyRule": {
            "if": {"field": "type", "equals": "Microsoft.OperationalInsights/workspaces"},
            "then": {
                "effect": "[parameters('effect')]",
                "details": {"type": "Microsoft.SecurityInsights/onboardingStates", "name": "default"},
            },
        },
    },
}


def _pricing(subscription, plan, tier):
    return {
        "id": f"/subscriptions/{subscription}/providers/Microsoft.Security/pricings/{plan}",
        "name": plan,
        "type": "Microsoft.Security/pricings",
        "properties": {"pricingTier": tier},
    }


def _enablement(pricings=None, *, states=None, sentinel=None, diagnostics=None):
    """Snapshot sections the enablement checks read: pricings per subscription, Sentinel and their compliance."""
    extra = {"defender": {"pricings": pricings or {}}, "policy": {}}
    if states is not None:
        extra["policy"]["enablement_states"] = states
    if sentinel is not None:
        extra["sentinel"] = sentinel
    if diagnostics is not None:
        extra["monitor"] = {"diagnostic_settings": diagnostics}
    return extra


def _plan_sources(subscriptions=(SUB_A, SUB_B), states=True):
    result = [
        {"component": "Defender for Cloud Plans", "scope": f"/subscriptions/{sub}", "complete": True, "item_count": 2}
        for sub in subscriptions
    ]
    if states:
        result.append({"component": "Azure Policy Enablement States", "scope": ",".join(subscriptions), "complete": True, "item_count": 0})
    return result


ACCOUNT_A = _resource("aoai-a", ACCOUNTS, SUB_A, kind="OpenAI")
ROOT_OBSERVED = [f"/subscriptions/{SUB_A}", f"/subscriptions/{SUB_B}"]


class EnablementPolicyTests(unittest.TestCase):
    """Defender for Cloud plan and Microsoft Sentinel onboarding policies, judged per subscription or workspace."""

    def test_direct_and_initiative_plan_parameters_are_resolved_per_member_not_per_definition(self):
        custom = _plan_definition("select-plan", "[parameters('plan')]", ("AuditIfNotExists", "Disabled"),
                                  "AuditIfNotExists", scope=ROOT, policy_type="Custom")
        custom["properties"]["parameters"]["plan"] = {"type": "String", "defaultValue": "CloudPosture"}
        initiative = {
            "id": ROOT + "/providers/Microsoft.Authorization/policySetDefinitions/i",
            "type": "Microsoft.Authorization/policySetDefinitions",
            "properties": {"policyDefinitions": [{
                "policyDefinitionId": custom["id"], "policyDefinitionReferenceId": "one",
                "parameters": {"plan": {"value": "[parameters('chosen')]"}, "effect": {"value": "Disabled"}},
            }]},
        }
        ai = _assignment("base", initiative, ROOT, parameters={"chosen": {"value": "AI"}})
        cspm = _assignment("audit", custom, "/", "AuditIfNotExists")
        other = _assignment("other", custom, ROOT, "AuditIfNotExists", parameters={"plan": {"value": "StorageAccounts"}})
        unresolved = _assignment("unresolved", initiative, ROOT)
        prices = {SUB_A: [_pricing(SUB_A, "AI", "Free"), _pricing(SUB_A, "CloudPosture", "Standard")]}
        register = _register([ai, cspm, other, unresolved], [custom, initiative], [ACCOUNT_A],
                             snapshot_extra=_enablement(prices), extra_sources=_plan_sources())
        row = _row(register, "select-plan", ROOT)
        self.assertEqual(len(row["assignments"]), 2)
        self.assertEqual(len(row["coverage"]["resources"]), 1)
        plans = row["coverage"]["resources"][0]["plans"]
        self.assertEqual({r["plan"]: r["effect"] for r in plans}, {"CloudPosture": "auditifnotexists", "AI": "disabled"})
        self.assertIn("Defender for AI Services", row["gap"]["items"][0]["text"])
        self.assertEqual(row["gap"]["impact"]["label"], "1 impacted subscription")
        self.assertTrue(any("Enablement not verified" in note for note in register["limitations"]))
        self.assertNotIn("subscriptions and subscriptions", row["verify"])
        csv = next(r for r in policy_register_rows_csv(register) if r["definition_id"] == row["definition_id"])
        self.assertIn("AI: Disabled", csv["subscriptions"])
        self.assertEqual(csv["resources"], "")
        unknown = _assignment("unknown", custom, ROOT, "AuditIfNotExists", parameters={"plan": {"value": "[unresolved()]"}})
        register = _register([ai, unknown], [custom, initiative], [ACCOUNT_A],
                             snapshot_extra=_enablement(prices), extra_sources=_plan_sources())
        self.assertEqual(_row(register, "select-plan", ROOT)["gap"]["status"], "UNCERTAIN")

    def test_an_audit_record_does_not_prove_another_plan_compliant_or_require_deployment(self):
        definition = _plan_definition("mixed", "[parameters('plan')]", ("AuditIfNotExists", "DeployIfNotExists"),
                                      "AuditIfNotExists", deploy=True, scope=ROOT, policy_type="Custom")
        definition["properties"]["parameters"]["plan"] = {"type": "String"}
        deploy = definition["properties"]["policyRule"]["then"]["details"]["deployment"]["properties"]
        deploy["parameters"] = {"plan": {"value": "[parameters('plan')]"}}
        audit = _assignment("observe", definition, ROOT, "AuditIfNotExists", parameters={"plan": {"value": "AI"}})
        configure = _assignment("configure", definition, ROOT, "DeployIfNotExists", parameters={"plan": {"value": "CloudPosture"}})
        prices = {SUB_A: [_pricing(SUB_A, "AI", "Standard"), _pricing(SUB_A, "CloudPosture", "Free")]}
        record = _state(audit, definition, f"/subscriptions/{SUB_A}")
        register = _register([audit, configure], [definition], [ACCOUNT_A], extra_sources=_plan_sources(),
                             snapshot_extra=_enablement(prices, states=[record]))
        row = _row(register, "mixed", ROOT)
        self.assertEqual(row["gap"]["kinds"], ["compliance"])
        self.assertNotIn("remediation task", row["gap"]["items"][0]["action"])
        reasons = row["gap"]["impact"]["resources"][0]["reasons"]
        self.assertIn("plan is on (Standard)", reasons[0]["text"])
        self.assertNotIn("CSPM", reasons[0]["text"])
        self.assertIn("CSPM plan is off (Free); no matching compliance result", reasons[1]["text"])
        outside = _assignment("elsewhere", definition, f"/subscriptions/{SUB_B}", "Disabled", parameters={"plan": {"value": "AI"}})
        row = _row(_register([outside], [definition], [ACCOUNT_A], snapshot_extra=_enablement(prices)), "mixed", ROOT)
        self.assertEqual(row["gap"]["status"], "NONE")
        self.assertIn("No plan selected", row["outcome"])

    def test_microsoft_batch_selects_only_true_switches_and_keeps_one_aggregate_record(self):
        guid = "27ac9ca0-9bc7-4f82-be36-a9023a132e01"
        batch = _plan_definition(guid, "global", ("DeployIfNotExists", "Disabled"), "DeployIfNotExists", deploy=True)
        switches = ("enableAi", "enableCloudPosture", "enableContainers")
        props = batch["properties"]
        props["parameters"].update({k: {"type": "Boolean", "defaultValue": False} for k in switches})
        rule = props["policyRule"]
        rule["if"] = {"allOf": [rule["if"], {"anyOf": [{"value": f"[parameters('{k}')]", "equals": True} for k in switches]}]}
        details = rule["then"]["details"]
        details.update(type="Microsoft.Security/batchPricings", existenceCondition={
            "count": {"field": "Microsoft.Security/batchPricings/plansConfigurations[*]"}, "equals": 2,
        })
        deploy = details["deployment"]["properties"]
        deploy["parameters"] = {k: {"value": f"[parameters('{k}')]"} for k in switches}
        deploy["template"]["variables"] = {"plansConfigurations": [
            {"planName": name, "properties": {"pricingTier": "Standard"}} for name in ("AI", "CloudPosture")
        ]}
        deploy["template"]["resources"] = [{
            "type": details["type"], "name": "global", "properties": {"plansConfigurations": "[variables('plansConfigurations')]"},
        }]

        def run(**values):
            assignment = _assignment("plans", batch, ROOT, "DeployIfNotExists", parameters={k: {"value": v} for k, v in values.items()})
            record = _state(assignment, batch, f"/subscriptions/{SUB_A}")
            prices = {SUB_A: [_pricing(SUB_A, p, "Standard") for p in ("AI", "CloudPosture")]}
            result = _register([assignment], [batch], [ACCOUNT_A], snapshot_extra=_enablement(prices, states=[record]), extra_sources=_plan_sources())
            return [row for row in result["rows"] if row["definition_id"] == batch["id"].lower()]

        self.assertEqual(run(), [])
        self.assertEqual(run(enableContainers=True, enableAi="true"), [])
        self.assertEqual(run(enableCloudPosture=True)[0]["enablement"]["plan"], "CloudPosture")
        row, = run(enableAi=True, enableCloudPosture=True, enableContainers=True)
        self.assertEqual(row["states"]["counts"], {"NonCompliant": 1})
        self.assertEqual(len(row["coverage"]["resources"]), 1)
        self.assertEqual(row["gap"]["impact"]["label"], "1 impacted subscription")
        self.assertIn("failed condition isn't established", row["gap"]["impact"]["resources"][0]["reasons"][0]["text"])
        self.assertIn("managed identity", row["gap"]["items"][0]["action"])
        self.assertIn("data sharing", row["gap"]["items"][0]["action"])
        initiative = {
            "id": ROOT + "/providers/Microsoft.Authorization/policySetDefinitions/batch",
            "type": "Microsoft.Authorization/policySetDefinitions",
            "properties": {"policyDefinitions": [{
                "policyDefinitionId": batch["id"], "policyDefinitionReferenceId": "plans",
                "parameters": {"enableAi": {"value": "[parameters('aiOn')]"}},
            }]},
        }
        selected = _assignment("selected", initiative, ROOT, parameters={"aiOn": {"value": True}})
        ignored = _assignment("ignored", initiative, ROOT, parameters={"aiOn": {"value": False}})
        register = _register([selected, ignored], [batch, initiative], [ACCOUNT_A], snapshot_extra=_enablement())
        member, = _row(register, guid)["assignments"]
        self.assertEqual((member["reference_id"], member["plans"]), ("plans", ["AI"]))
        props["version"] = "2.0.0"
        self.assertEqual(run(enableAi=True), [])

    def test_subscription_name_uses_the_arm_id_and_an_ineligible_target_cannot_be_a_coverage_gap(self):
        definition = deepcopy(AI_PLAN_DEFINITION)
        rule = definition["properties"]["policyRule"]
        rule["if"] = {"allOf": [rule["if"], {"field": "name", "equals": SUB_A}]}
        assignment = _assignment("limit", definition, f"/subscriptions/{SUB_A}", "AuditIfNotExists")
        inventory = [ACCOUNT_A, _resource("aoai-b", ACCOUNTS, SUB_B)]
        register = _register([assignment], [definition], inventory, snapshot_extra=_enablement({}), extra_sources=_plan_sources())
        row = _row(register, AI_PLAN_AUDIT)
        self.assertEqual([r["result"] for r in row["coverage"]["resources"]], ["APPLIED", "RULE_OUT"])
        self.assertEqual(row["gap"]["status"], "NONE")
        wrong_version = _assignment("version", definition, ROOT, "Disabled", version="2.*.*", not_scopes=[f"/subscriptions/{SUB_A}"])
        result = _register([wrong_version], [definition], [ACCOUNT_A], snapshot_extra=_enablement({}), extra_sources=_plan_sources())
        self.assertEqual(_row(result, AI_PLAN_AUDIT)["gap"]["status"], "UNCERTAIN")
        disabled = _assignment("disabled", definition, ROOT, "Disabled")
        result = _register([disabled], [definition], [ACCOUNT_A], snapshot_extra=_enablement(),
                           skip={("Azure Policy Exemptions", SUB_A)}, extra_sources=_plan_sources())
        self.assertEqual(_row(result, AI_PLAN_AUDIT)["gap"]["status"], "UNCERTAIN")

    def test_the_two_queries_never_cross_link_and_count_excluded_records_separately(self):
        plan = _assignment("plan", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists")
        ai = _assignment("network", NETWORK_DEFINITION, ROOT)
        sub_state = _state(plan, AI_PLAN_DEFINITION, f"/subscriptions/{SUB_A}")
        outside = _state(plan, AI_PLAN_DEFINITION, f"/subscriptions/{SUB_B}", subscription=SUB_B)
        wrong = _state(ai, NETWORK_DEFINITION, ACCOUNT_A["id"])
        result = _register([plan, ai], [AI_PLAN_DEFINITION, NETWORK_DEFINITION], [ACCOUNT_A], states=[sub_state],
                           snapshot_extra=_enablement({}, states=[wrong, outside]), extra_sources=_plan_sources())
        counts = result["counts"]
        self.assertEqual((counts["states_linked"], counts["states_unlinked"]), (0, 1))
        self.assertEqual((counts["enablement_states_linked"], counts["enablement_states_excluded"], counts["enablement_states_unlinked"]), (0, 1, 1))
        self.assertEqual(_row(result, AI_PLAN_AUDIT)["gap"]["status"], "NONE")
        self.assertEqual(_row(result, NETWORK)["states"]["counts"], {})
        for component in ("Azure Policy States", "Azure Policy Enablement States"):
            sources = _plan_sources(states=False) + [{"component": component, "scope": SUB_A, "complete": False}]
            if component == "Azure Policy States":
                sources.append({"component": "Azure Policy Enablement States", "complete": True, "item_count": 1})
            result = _register([plan], [AI_PLAN_DEFINITION], [ACCOUNT_A], subscriptions=(SUB_A,),
                               skip={(component, SUB_A)}, extra_sources=sources,
                               snapshot_extra=_enablement({}, states=[sub_state] if component == "Azure Policy States" else []))
            counts = result["counts"]
            prefix = "" if component == "Azure Policy States" else "enablement_"
            self.assertEqual(counts[prefix + "states_read"], "failed")
            self.assertIsNone(counts[prefix + "states_returned"])
            self.assertEqual(counts["enablement_states_linked"], int(not prefix))
            self.assertNotIn("no compliance results are shown", " ".join(result["limitations"]))

    def test_arm_id_conditions_match_only_the_evaluated_subscription_or_workspace(self):
        definition = deepcopy(AI_PLAN_DEFINITION)
        props = definition["properties"]
        props["parameters"]["target"] = {"type": "String"}
        rule = props["policyRule"]
        rule["if"] = {"allOf": [rule["if"], {"field": "id", "equals": "[parameters('target')]"}]}
        sid = f"/subscriptions/{SUB_A}"
        inventory = [ACCOUNT_A, _resource("other", ACCOUNTS, SUB_B)]
        for version, expected, linked in ((None, ["APPLIED", "RULE_OUT"], 1), ("2.*.*", ["UNVERIFIED", "UNVERIFIED"], 0)):
            assignment = _assignment("id", definition, ROOT, "AuditIfNotExists", version=version,
                                     parameters={"target": {"value": sid.upper()}})
            state = _state(assignment, definition, sid)
            register = _register([assignment], [definition], inventory, extra_sources=_plan_sources(),
                                 snapshot_extra=_enablement(states=[state]))
            row = _row(register, AI_PLAN_AUDIT)
            self.assertEqual([t["result"] for t in row["coverage"]["resources"]], expected)
            self.assertEqual(len(row["states"]["records"]), linked)
            self.assertEqual(row["gap"]["kinds"], ["compliance"] if linked else [])
        sentinel = deepcopy(SENTINEL_DEFINITION)
        rule = sentinel["properties"]["policyRule"]
        rule["if"] = {"allOf": [rule["if"], {"field": "id", "in": [WORKSPACE]}]}
        assignment = _assignment("logs", sentinel, ROOT, "AuditIfNotExists")
        workspaces = [WORKSPACE, WORKSPACE.replace("law-ai", "law- ai")]
        data = {
            "workspaces": {wid: {"id": wid} for wid in workspaces},
            "routes": [{"source_id": ACCOUNT_A["id"], "workspace_id": wid, "destination_status": "INCLUDED"} for wid in workspaces],
        }
        register = _register([assignment], [sentinel], inventory, extra_sources=_plan_sources(),
                             snapshot_extra=_enablement(sentinel=data, states=[_state(assignment, sentinel, WORKSPACE)]))
        row = _row(register, SENTINEL_CUSTOM, ROOT)
        self.assertEqual({t["id"]: t["result"] for t in row["coverage"]["resources"]}, {WORKSPACE: "APPLIED", workspaces[1]: "RULE_OUT"})
        self.assertEqual(row["states"]["counts"], {"NonCompliant": 1})

    def test_partial_pricing_and_conflicting_tiers_cannot_prove_zero_impact(self):
        assignment = _assignment("disabled", AI_PLAN_DEFINITION, ROOT, "Disabled")
        for complete in (False, True):
            prices = [_pricing(SUB_A, "AI", "Standard")]
            if complete:
                prices.append(_pricing(SUB_A, "AI", "Free"))
            sources = _plan_sources()
            sources[0]["complete"] = complete
            result = _register([assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement({SUB_A: prices}), extra_sources=sources)
            self.assertEqual(_row(result, AI_PLAN_AUDIT)["gap"]["impact"]["status"], "unknown")

    def test_individual_pricing_reads_establish_only_the_recovered_plan(self):
        sources = [
            {"component": f"Defender for Cloud Plans ({plan})", "scope": f"/subscriptions/{SUB_A}", "complete": plan == "AI"}
            for plan in ("AI", "CloudPosture")
        ]
        for definition, expected in ((AI_PLAN_DEFINITION, "none"), (CSPM_DEFINITION, "unknown")):
            assignment = _assignment("disabled", definition, ROOT, "Disabled")
            result = _register([assignment], [definition], [ACCOUNT_A], extra_sources=sources,
                               snapshot_extra=_enablement({SUB_A: [_pricing(SUB_A, "AI", "Standard")]}))
            self.assertEqual(_row(result, definition["name"])["gap"]["impact"]["status"], expected)

    def test_configured_destinations_use_only_ai_linked_sources_including_cross_subscription(self):
        other = WORKSPACE.replace(SUB_A, SUB_B)
        gateway = _resource("gateway", "Microsoft.ApiManagement/service", SUB_A)
        vault = _resource("vault", "Microsoft.KeyVault/vaults", SUB_A)
        ids = [ACCOUNT_A["id"], gateway["id"], vault["id"]]
        evidence = build_policy_evidence({
            "subscriptions": [{"subscriptionId": SUB_A}, {"subscriptionId": SUB_B}],
            "resources": [{**ACCOUNT_A, "properties": {"keyVault": vault["id"]}}, gateway],
            "dependencies": [vault],
            "apim": {"relationships": {gateway["id"]: {"matched_resource_ids": [ACCOUNT_A["id"]]}}},
            "sentinel": {
                "workspaces": {other: {"id": other}, WORKSPACE_ENTRA: {"id": WORKSPACE_ENTRA}},
                "routes": [{"source_id": source, "workspace_id": other, "destination_status": "INCLUDED"} for source in ids] + [
                    {"source_id": f"/subscriptions/{SUB_A}", "workspace_id": WORKSPACE_ENTRA, "destination_status": "INCLUDED"},
                    {"source_id": f"/subscriptions/{SUB_B}", "workspace_id": "/subscriptions/out", "destination_status": "UNREADABLE"},
                ],
                "onboarding": {other: [{"id": WORKSPACE + "/providers/Microsoft.SecurityInsights/onboardingStates/default"}]},
            },
        })["enablement"]
        target, = evidence["workspaces"]
        self.assertEqual((target["id"], target["log_sources"], target["linked_sources"]), (other, 1, 2))
        self.assertEqual((target["onboarding"], evidence["workspaces_outside_scope"]), ("unknown", 0))

    def test_unresolved_gateway_is_not_a_missing_destination_when_an_ai_link_proves_the_same_workspace(self):
        gateway = _resource("gateway", "Microsoft.ApiManagement/service", SUB_A)
        for destination in (WORKSPACE, WORKSPACE_ENTRA):
            evidence = build_policy_evidence({
                "subscriptions": [{"subscriptionId": SUB_A}],
                "resources": [ACCOUNT_A, gateway],
                "apim": {"relationships": {gateway["id"]: {"matched_resource_ids": []}}},
                "ai_details": {"app_insights_links": [{
                    "account_id": ACCOUNT_A["id"], "workspace_id": WORKSPACE, "workspace_status": "INCLUDED",
                }]},
                "sentinel": {
                    "workspaces": {wid: {"id": wid} for wid in (WORKSPACE, WORKSPACE_ENTRA)},
                    "routes": [{"source_id": gateway["id"], "workspace_id": destination, "destination_status": "INCLUDED"}],
                },
            })["enablement"]
            workspace, = evidence["workspaces"]
            self.assertEqual((workspace["id"], workspace["linked_sources"], workspace["app_insights"]), (WORKSPACE, 0, 1))
            self.assertEqual(evidence["unverified_source_links"], 1)
            self.assertEqual(evidence["discovery_incomplete"], destination != WORKSPACE)

    def test_a_plan_policy_is_about_subscriptions_holding_ai_resources_and_its_records_for_them(self):
        assignment = _assignment("root-ai-plan", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists", observed=ROOT_OBSERVED)
        states = [
            _state(assignment, AI_PLAN_DEFINITION, f"/subscriptions/{SUB_A}"),
            _state(assignment, AI_PLAN_DEFINITION, f"/subscriptions/{SUB_B}", subscription=SUB_B),
        ]
        register = _register(
            [assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A],
            snapshot_extra=_enablement({SUB_A: [_pricing(SUB_A, "AI", "Free")], SUB_B: [_pricing(SUB_B, "AI", "Free")]}, states=states),
            extra_sources=_plan_sources(),
        )
        row = _row(register, AI_PLAN_AUDIT)
        self.assertEqual(row["enablement"]["control"], "defender-ai")
        self.assertEqual(row["family"], "threat")
        # Sub B holds no AI resources and its inventory read completed: not a target, and its record isn't counted.
        self.assertEqual([item["name"] for item in row["coverage"]["resources"]], ["Sub 1"])
        self.assertEqual(row["coverage"]["resources"][0]["effect"], "auditifnotexists")
        self.assertEqual(row["states"]["counts"], {"NonCompliant": 1})
        self.assertEqual(len(row["states"]["records_not_counted"]), 1)
        gap = row["gap"]
        self.assertEqual((gap["status"], gap["kinds"]), ("GAP", ["compliance"]))
        self.assertIn("1 subscription non-compliant", gap["items"][0]["text"])
        impact = gap["impact"]
        self.assertEqual((impact["status"], impact["label"]), ("affected", "1 impacted subscription"))
        self.assertIn("plan is off (Free)", impact["resources"][0]["reasons"][0]["text"])
        counts = register["counts"]["gaps"]
        self.assertEqual((counts["impacted_subscriptions"], counts["impacted_resources"]), (1, 0))
        self.assertIn("Sub 1: Defender for AI Services plan is off (Free)", policy_register_rows_csv(register)[
            [r["definition_id"] for r in register["rows"]].index(row["definition_id"])]["actual_state"])

    def test_disabled_or_not_enforced_plan_policies_are_gaps_only_where_they_switch_something_off(self):
        pricings = {SUB_A: [_pricing(SUB_A, "AI", "Standard"), _pricing(SUB_A, "CloudPosture", "Free")]}
        sources = _plan_sources(states=False)

        def gap(definition, effect, mode="Default"):
            assignment = _assignment("root", definition, ROOT, effect, mode=mode, observed=ROOT_OBSERVED)
            register = _register([assignment], [definition], [ACCOUNT_A], snapshot_extra=_enablement(pricings), extra_sources=sources)
            return _row(register, definition["name"])["gap"]

        disabled = gap(CSPM_DEFINITION, "Disabled")
        self.assertEqual((disabled["status"], [item["code"] for item in disabled["items"]]), ("GAP", ["disabled"]))
        self.assertIn("in Sub 1", disabled["items"][0]["text"])
        # Disabled leaves the plan unmanaged; with it off, the subscription is exposed.
        self.assertEqual(disabled["impact"]["status"], "affected")
        self.assertIn("plan is off (Free)", disabled["impact"]["resources"][0]["reasons"][0]["text"])
        self.assertEqual([item["code"] for item in gap(CSPM_DEFINITION, "DeployIfNotExists", "DoNotEnforce")["items"]], ["donotenforce"])
        # AuditIfNotExists still reports in DoNotEnforce, and it's the strongest effect the definition offers.
        self.assertEqual(gap(AI_PLAN_DEFINITION, "AuditIfNotExists", "DoNotEnforce")["status"], "NONE")
        self.assertEqual(gap(AI_PLAN_DEFINITION, "AuditIfNotExists")["status"], "NONE")
        disabled_on = gap(AI_PLAN_DEFINITION, "Disabled")
        self.assertEqual((disabled_on["status"], disabled_on["impact"]["status"]), ("GAP", "none"))
        self.assertEqual(disabled_on["impact"]["note"], "Not impacted: 1 already with the plan on.")

    def test_resource_group_carve_outs_never_remove_a_subscription_but_its_own_exclusion_does(self):
        pricings = {SUB_A: [_pricing(SUB_A, "AI", "Free")]}
        sources = _plan_sources(states=False)
        rg_excluded = _assignment(
            "root", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists", observed=ROOT_OBSERVED,
            not_scopes=[f"/subscriptions/{SUB_A}/resourceGroups/rg-ai"],
        )
        row = _row(_register([rg_excluded], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement(pricings), extra_sources=sources), AI_PLAN_AUDIT)
        self.assertEqual(row["coverage"]["resources"][0]["result"], "APPLIED")
        # Only a resource group is assigned: an assignment there can't evaluate the subscription itself.
        group = _assignment("rg-only", AI_PLAN_DEFINITION, f"/subscriptions/{SUB_A}/resourceGroups/rg-ai", "AuditIfNotExists")
        row = _row(_register([group], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement(pricings), extra_sources=sources), AI_PLAN_AUDIT)
        self.assertEqual(row["coverage"]["resources"][0]["result"], "NOT_APPLIED")
        self.assertEqual([item["code"] for item in row["gap"]["items"]], ["not_applied"])
        sub_excluded = _assignment("root", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists", observed=ROOT_OBSERVED, not_scopes=[f"/subscriptions/{SUB_A}"])
        row = _row(_register([sub_excluded], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement(pricings), extra_sources=sources), AI_PLAN_AUDIT)
        self.assertEqual([item["code"] for item in row["gap"]["items"]], ["excluded"])
        self.assertEqual(row["gap"]["impact"]["status"], "affected")

    def test_a_location_selector_settles_the_subscription_level_resource(self):
        def target(kind):
            selectors = [{"name": "s", "selectors": [{"kind": "resourceWithoutLocation", kind: ["subscriptionLevelResources"]}]}]
            assignment = _assignment("root", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists", observed=ROOT_OBSERVED, selectors=selectors)
            register = _register([assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement({}), extra_sources=_plan_sources(states=False))
            return _row(register, AI_PLAN_AUDIT)["coverage"]["resources"][0]

        self.assertEqual(target("in")["result"], "APPLIED")
        self.assertEqual(target("notIn")["result"], "OUT_OF_ROLLOUT")

    def test_unread_relevance_plan_state_or_old_evidence_is_never_a_confirmed_gap_or_zero(self):
        # Sub B's inventory read failed: whether it holds AI resources (and needs the plan) isn't known.
        assignment = _assignment("sub-a", AI_PLAN_DEFINITION, f"/subscriptions/{SUB_A}", "Disabled")
        register = _register(
            [assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A], skip={("AI Resource Inventory", f"{SUB_A},{SUB_B}")},
            snapshot_extra=_enablement({}), extra_sources=_plan_sources(states=False),
        )
        gap = _row(register, AI_PLAN_AUDIT)["gap"]
        self.assertEqual([item["code"] for item in gap["items"]], ["disabled"])
        self.assertTrue(any("Sub 2: whether it holds AI resources isn't known" in item for item in gap["uncertain"]))
        # The plan's state wasn't read: impact stays unknown, never "no impacted subscriptions".
        self.assertEqual(gap["impact"]["status"], "unknown")
        legacy = _register([assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement({}), drop_enablement=True)
        row = _row(legacy, AI_PLAN_AUDIT)
        self.assertEqual((row["outcome"], row["gap"]["status"]), ("Not verified", "UNCERTAIN"))
        self.assertTrue(any("saved before AIxSec checked" in item for item in legacy["limitations"]))

    def test_unassigned_plan_and_sentinel_policies_are_never_gaps(self):
        register = _register([], [AI_PLAN_DEFINITION, CSPM_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement({}), extra_sources=_plan_sources(states=False))
        rows = [row for row in register["rows"] if row.get("enablement")]
        self.assertEqual({row["enablement"]["control"] for row in rows}, {"defender-ai", "defender-cspm"})
        self.assertEqual({row["gap"]["status"] for row in rows}, {"NOT_ASSIGNED"})
        self.assertEqual(register["counts"]["gaps"]["by_family"]["threat"], 0)

    def test_the_ai_compliance_read_never_stands_in_for_the_enablement_read(self):
        assignment = _assignment("root", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists", observed=ROOT_OBSERVED)
        register = _register([assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A], snapshot_extra=_enablement({}), extra_sources=_plan_sources(states=False))
        row = _row(register, AI_PLAN_AUDIT)
        self.assertEqual(register["counts"]["states_read"], "complete")
        self.assertEqual(register["counts"]["enablement_states_read"], "absent")
        self.assertEqual(row["states"]["status"], "not-read")
        self.assertTrue(any("Defender for Cloud plan and Microsoft Sentinel" in item and "compliance" in item.lower() for item in register["limitations"]))

    def test_sentinel_onboarding_is_judged_on_workspaces_receiving_ai_logs_only(self):
        sentinel = {
            "workspaces": {WORKSPACE: {"id": WORKSPACE, "name": "law-ai", "location": "eastus"}, WORKSPACE_ENTRA: {"id": WORKSPACE_ENTRA, "name": "law-entra"}},
            "routes": [{"source_id": ACCOUNT_A["id"], "workspace_id": WORKSPACE, "destination_status": "INCLUDED"}],
            "onboarding": {WORKSPACE: [], WORKSPACE_ENTRA: []},
        }
        sources = [
            {"component": "Microsoft Sentinel Onboarding", "scope": workspace, "complete": True, "item_count": 0}
            for workspace in (WORKSPACE, WORKSPACE_ENTRA)
        ]
        assignment = _assignment("sentinel", SENTINEL_DEFINITION, f"/subscriptions/{SUB_A}", "Disabled")
        register = _register(
            [assignment], [SENTINEL_DEFINITION], [ACCOUNT_A],
            snapshot_extra=_enablement({}, sentinel=sentinel, diagnostics={ACCOUNT_A["id"].lower(): []}), extra_sources=sources,
        )
        row = _row(register, SENTINEL_CUSTOM, ROOT)
        self.assertEqual((row["enablement"]["control"], row["enablement"]["mechanism"], row["source"]), ("sentinel", "onboarding-state", "Custom"))
        self.assertEqual([item["name"] for item in row["coverage"]["resources"]], ["law-ai"])
        gap = row["gap"]
        self.assertEqual([item["code"] for item in gap["items"]], ["disabled"])
        self.assertIn("Disabled for workspace law-ai in Sub 1", gap["items"][0]["text"])
        self.assertEqual((gap["impact"]["label"], gap["impact"]["resources"][0]["id"]), ("1 impacted workspace", WORKSPACE))
        self.assertIn("Not onboarded to Microsoft Sentinel", gap["impact"]["resources"][0]["reasons"][0]["text"])
        sentinel["onboarding"][WORKSPACE] = [{"id": WORKSPACE + "/providers/Microsoft.SecurityInsights/onboardingStates/default"}]
        sources[0]["item_count"] = 1
        for complete, expected in ((False, "unknown"), (True, "none")):
            diagnostic = {"component": "AI Resource Diagnostic Settings", "scope": ACCOUNT_A["id"], "complete": complete}
            register = _register(
                [assignment], [SENTINEL_DEFINITION], [ACCOUNT_A], extra_sources=[*sources, diagnostic],
                snapshot_extra=_enablement(sentinel=sentinel, diagnostics={ACCOUNT_A["id"]: []}),
            )
            self.assertEqual(_row(register, SENTINEL_CUSTOM, ROOT)["gap"]["impact"]["status"], expected)

    def test_a_non_compliant_full_feature_plan_policy_with_the_plan_on_points_at_its_other_conditions(self):
        extension = {
            "count": {
                "field": "Microsoft.Security/pricings/extensions[*]",
                "where": {"allOf": [
                    {"field": "Microsoft.Security/pricings/extensions[*].name", "equals": "AIPromptEvidence"},
                    {"field": "Microsoft.Security/pricings/extensions[*].isEnabled", "equals": "True"},
                ]},
            },
            "equals": 1,
        }
        full = _plan_definition("b1b2b3b4-0000-4000-8000-000000000002", "AI", ("DeployIfNotExists", "Disabled"), "DeployIfNotExists", deploy=True, extra=extension, scope=ROOT, policy_type="Custom")
        assignment = _assignment("root-full", full, ROOT, "DeployIfNotExists", observed=ROOT_OBSERVED)
        register = _register(
            [assignment], [full], [ACCOUNT_A],
            snapshot_extra=_enablement({SUB_A: [_pricing(SUB_A, "AI", "Standard")]}, states=[
                {**_state(assignment, full, f"/subscriptions/{SUB_A}"), "timestamp": "2026-12-15T10:00:00Z"}
            ]),
            extra_sources=_plan_sources(),
        )
        row = _row(register, full["name"], ROOT)
        self.assertEqual(row["enablement"]["extra"], ["extension settings for AIPromptEvidence"])
        gap = row["gap"]
        self.assertEqual(gap["kinds"], ["compliance"])
        self.assertIn("doesn't by itself show the plan is off", gap["items"][0]["text"])
        reason = gap["impact"]["resources"][0]["reasons"][0]["text"]
        self.assertIn("2026-12-15T10:00:00Z", reason)
        self.assertIn("plan is on (Standard)", reason)
        self.assertIn("may predate changes", reason)
        self.assertNotIn("aren't met", reason)
        self.assertEqual(row["action"][0]["text"], gap["items"][0]["action"])
        self.assertNotIn("Turn on", row["action"][0]["text"])

    def test_a_resource_group_exemption_never_exempts_the_subscription_but_its_own_waiver_does(self):
        pricings = {SUB_A: [_pricing(SUB_A, "AI", "Free")]}
        assignment = _assignment("root", AI_PLAN_DEFINITION, ROOT, "AuditIfNotExists", observed=ROOT_OBSERVED)

        def result(scope, category="Waiver"):
            exemption = {
                "id": f"{scope}/providers/Microsoft.Authorization/policyExemptions/x",
                "properties": {"policyAssignmentId": assignment["id"], "exemptionCategory": category},
                "observedAtScopes": [f"/subscriptions/{SUB_A}"],
            }
            register = _register([assignment], [AI_PLAN_DEFINITION], [ACCOUNT_A], exemptions=[exemption], snapshot_extra=_enablement(pricings), extra_sources=_plan_sources(states=False))
            return _row(register, AI_PLAN_AUDIT)

        self.assertEqual(result(f"/subscriptions/{SUB_A}/resourceGroups/rg-ai")["coverage"]["resources"][0]["result"], "APPLIED")
        waived = result(f"/subscriptions/{SUB_A}")
        self.assertEqual([item["code"] for item in waived["gap"]["items"]], ["exempt"])
        self.assertEqual(waived["gap"]["impact"]["status"], "affected")
        self.assertEqual(result(f"/subscriptions/{SUB_A}", "Mitigated")["gap"]["status"], "NONE")

    def test_enablement_records_never_admit_an_unrelated_subscription_policy(self):
        locations = _definition("e56962a6-4747-49cd-b67b-bf8b01975c4c", "2.0.0", {"field": "location", "notIn": "[parameters('listOfAllowedLocations')]"}, effects=("Deny",), default="Deny")
        assignment = _assignment("allowed-locations", locations, ROOT, "Deny", observed=ROOT_OBSERVED)
        register = _register(
            [assignment], [locations], [ACCOUNT_A],
            snapshot_extra=_enablement({}, states=[_state(assignment, locations, f"/subscriptions/{SUB_A}")]), extra_sources=_plan_sources(),
        )
        self.assertNotIn(_definition_id(locations["name"]).lower(), [row["definition_id"] for row in register["rows"]])


if __name__ == "__main__":
    unittest.main()
