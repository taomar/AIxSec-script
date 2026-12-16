import copy
import unittest

from aixsec.assessment.policy import POLICY_IDS, build_policy_decisions


SUBSCRIPTION_ID = "11111111-1111-1111-1111-111111111111"
SUBSCRIPTION_SCOPE = f"/subscriptions/{SUBSCRIPTION_ID}"


def _builtin_definition(
    policy_id: str,
    version: str,
    *,
    parameters=None,
):
    return {
        "id": f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}",
        "type": "Microsoft.Authorization/policyDefinitions",
        "properties": {
            "policyType": "BuiltIn",
            "version": version,
            "parameters": parameters
            or {
                "effect": {
                    "type": "String",
                    "defaultValue": "Audit",
                }
            },
            "policyRule": {
                "if": {"field": "type", "equals": "ignored-for-catalog-built-in"},
                "then": {"effect": "[parameters('effect')]"},
            },
        },
    }


def _assignment(
    name: str,
    definition_id: str,
    *,
    scope: str = SUBSCRIPTION_SCOPE,
    parameters=None,
):
    return {
        "id": f"{scope}/providers/Microsoft.Authorization/policyAssignments/{name}",
        "name": name,
        "properties": {
            "scope": scope,
            "policyDefinitionId": definition_id,
            "enforcementMode": "Default",
            "parameters": parameters
            or {"effect": {"value": "Deny"}},
        },
        "observedAtScopes": [scope],
    }


def _snapshot(assignments, definitions, *, exemptions=None, states=None, resources=None):
    return {
        "metadata": {"generated_at": "2026-12-16T00:00:00Z"},
        "subscriptions": [
            {
                "subscriptionId": SUBSCRIPTION_ID,
                "displayName": "Synthetic subscription",
            }
        ],
        "resources": resources or [],
        "coverage_gaps": [],
        "policy": {
            "assignments": assignments,
            "definitions": {
                key.lower(): value for key, value in definitions.items()
            },
            "exemptions": exemptions or [],
            "states": states or [],
        },
    }


def _decision(decisions, scenario):
    return next(item for item in decisions if item["scenario"] == scenario)


class PolicyDecisionTests(unittest.TestCase):
    def test_network_restrict_deny_blocks_unrestricted_but_not_selected_networks(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        decisions = build_policy_decisions(
            _snapshot(
                [_assignment("network-deny", definition_id)],
                {
                    definition_id: _builtin_definition(
                        policy_id,
                        "3.3.0",
                    )
                },
            )
        )

        unrestricted = _decision(
            decisions,
            "aiservices-unrestricted-public",
        )
        selected = _decision(decisions, "aiservices-any-public")
        self.assertEqual("CONFIGURED_UNIVERSAL_DENY", unrestricted["decision_state"])
        self.assertIs(True, unrestricted["would_deny"])
        self.assertNotEqual("CONFIGURED_UNIVERSAL_DENY", selected["decision_state"])
        self.assertIsNone(selected["would_deny"])

    def test_resource_group_assignment_and_exemption_cannot_be_subscription_pass(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        resource_group_scope = f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg-ai"
        rg_assignment = _assignment(
            "rg-deny",
            definition_id,
            scope=resource_group_scope,
        )
        rg_assignment["observedAtScopes"] = [resource_group_scope]
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [rg_assignment],
                    {
                        definition_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        )
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual("CONFIGURED_TARGETED_DENY", decision["decision_state"])

        subscription_assignment = _assignment(
            "subscription-deny",
            definition_id,
        )
        exemption = {
            "id": (
                f"{resource_group_scope}/providers/Microsoft.Authorization/"
                "policyExemptions/rg-waiver"
            ),
            "properties": {
                "policyAssignmentId": subscription_assignment["id"],
                "exemptionCategory": "Waiver",
            },
            "observedAtScopes": [resource_group_scope],
        }
        exempted = _decision(
            build_policy_decisions(
                _snapshot(
                    [subscription_assignment],
                    {
                        definition_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        )
                    },
                    exemptions=[exemption],
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual("CONFIGURED_TARGETED_DENY", exempted["decision_state"])

    def test_exemption_on_one_assignment_does_not_cancel_independent_deny(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        first = _assignment("first-deny", definition_id)
        second = _assignment("second-deny", definition_id)
        exemption = {
            "id": (
                f"{SUBSCRIPTION_SCOPE}/providers/Microsoft.Authorization/"
                "policyExemptions/first-only"
            ),
            "properties": {
                "policyAssignmentId": first["id"],
                "exemptionCategory": "Waiver",
            },
            "observedAtScopes": [SUBSCRIPTION_SCOPE],
        }
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [first, second],
                    {
                        definition_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        )
                    },
                    exemptions=[exemption],
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual("CONFIGURED_UNIVERSAL_DENY", decision["decision_state"])
        self.assertIs(True, decision["would_deny"])

    def test_custom_rule_with_location_condition_is_supporting_not_universal(self):
        definition_id = (
            f"{SUBSCRIPTION_SCOPE}/providers/Microsoft.Authorization/"
            "policyDefinitions/custom-network"
        )
        definition = {
            "id": definition_id,
            "type": "Microsoft.Authorization/policyDefinitions",
            "properties": {
                "policyType": "Custom",
                "policyRule": {
                    "if": {
                        "allOf": [
                            {
                                "field": "type",
                                "equals": "Microsoft.CognitiveServices/accounts",
                            },
                            {"field": "kind", "equals": "AIServices"},
                            {
                                "field": (
                                    "Microsoft.CognitiveServices/accounts/"
                                    "publicNetworkAccess"
                                ),
                                "equals": "Enabled",
                            },
                            {"field": "location", "equals": "eastus"},
                        ]
                    },
                    "then": {"effect": "Deny"},
                },
            },
        }
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [_assignment("custom", definition_id, parameters={})],
                    {definition_id: definition},
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual("CONFIGURED_UNIVERSAL_DENY", decision["decision_state"])
        self.assertIsNone(decision["would_deny"])

    def test_unresolved_initiative_parameter_does_not_prove_deny(self):
        policy_id = POLICY_IDS["network_restrict"]
        member_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        initiative_id = (
            f"{SUBSCRIPTION_SCOPE}/providers/Microsoft.Authorization/"
            "policySetDefinitions/ai-baseline"
        )
        initiative = {
            "id": initiative_id,
            "type": "Microsoft.Authorization/policySetDefinitions",
            "properties": {
                "policyType": "Custom",
                "parameters": {},
                "policyDefinitions": [
                    {
                        "policyDefinitionId": member_id,
                        "policyDefinitionReferenceId": "network-member",
                        "parameters": {
                            "effect": {
                                "value": "[parameters('missingNetworkEffect')]"
                            }
                        },
                    }
                ],
            },
        }
        assignment = _assignment("initiative", initiative_id, parameters={})
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [assignment],
                    {
                        initiative_id: initiative,
                        member_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        ),
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual("CONFIGURED_UNIVERSAL_DENY", decision["decision_state"])
        self.assertIsNone(decision["would_deny"])

    def test_modify_and_deny_ordering_remains_review(self):
        deny_id = POLICY_IDS["public_disable_legacy"]
        modify_id = POLICY_IDS["public_disable_modify"]
        deny_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{deny_id}"
        )
        modify_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{modify_id}"
        )
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [
                        _assignment("deny", deny_definition_id),
                        _assignment(
                            "modify",
                            modify_definition_id,
                            parameters={"effect": {"value": "Modify"}},
                        ),
                    ],
                    {
                        deny_definition_id: _builtin_definition(
                            deny_id,
                            "3.1.0",
                        ),
                        modify_definition_id: _builtin_definition(
                            modify_id,
                            "3.0.0",
                        ),
                    },
                )
            ),
            "openai-any-public",
        )
        self.assertEqual("DENY_AND_MODIFY_CONFIGURED", decision["decision_state"])
        self.assertEqual("REVIEW", decision["status"])
        self.assertIsNone(decision["would_deny"])

    def test_model_parameter_semantics_are_not_truthy_string_guesses(self):
        eligibility_id = POLICY_IDS["model_eligibility"]
        eligibility_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{eligibility_id}"
        )
        approved_id = POLICY_IDS["approved_models"]
        approved_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{approved_id}"
        )
        eligibility_parameters = {
            "effect": {"type": "String", "defaultValue": "Deny"},
            "onlyAllowDirectFromAzure": {
                "type": "Boolean",
                "defaultValue": False,
            },
            "denyPreviewModels": {
                "type": "Boolean",
                "defaultValue": False,
            },
        }
        approved_parameters = {
            "effect": {"type": "String", "defaultValue": "Deny"},
            "allowedPublishers": {"type": "Array", "defaultValue": []},
            "allowedAssetIds": {"type": "Array", "defaultValue": []},
        }
        decisions = build_policy_decisions(
            _snapshot(
                [
                    _assignment(
                        "eligibility",
                        eligibility_definition_id,
                        parameters={
                            "effect": {"value": "Deny"},
                            "onlyAllowDirectFromAzure": {"value": "false"},
                            "denyPreviewModels": {"value": "false"},
                        },
                    ),
                    _assignment(
                        "approved",
                        approved_definition_id,
                        parameters={
                            "effect": {"value": "Deny"},
                            "allowedPublishers": {"value": []},
                            "allowedAssetIds": {"value": []},
                        },
                    ),
                ],
                {
                    eligibility_definition_id: _builtin_definition(
                        eligibility_id,
                        "1.0.1",
                        parameters=eligibility_parameters,
                    ),
                    approved_definition_id: _builtin_definition(
                        approved_id,
                        "1.0.2",
                        parameters=approved_parameters,
                    ),
                },
            )
        )
        eligibility = _decision(decisions, "model-eligibility")
        approved = _decision(decisions, "approved-models")
        self.assertEqual(
            "DENY_EFFECT_WITH_NO_RESTRICTION",
            eligibility["decision_state"],
        )
        self.assertIsNone(eligibility["would_deny"])
        self.assertEqual("CONFIGURED_DENY_ALL_MODELS", approved["decision_state"])
        self.assertIs(True, approved["would_deny"])

    def test_search_builtin_and_exact_policy_state_join(self):
        policy_id = POLICY_IDS["search_public_disable"]
        definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        assignment = _assignment("search-deny", definition_id)
        correct_state = {
            "subscriptionId": SUBSCRIPTION_ID,
            "resourceId": (
                f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg-search/providers/"
                "Microsoft.Search/searchServices/search-one"
            ),
            "policyAssignmentId": assignment["id"],
            "policyDefinitionId": definition_id,
            "policyDefinitionReferenceId": "",
            "complianceState": "NonCompliant",
        }
        wrong_definition = {
            **copy.deepcopy(correct_state),
            "policyDefinitionId": (
                "/providers/Microsoft.Authorization/policyDefinitions/"
                "00000000-0000-0000-0000-000000000000"
            ),
        }
        wrong_resource = {
            **copy.deepcopy(correct_state),
            "resourceId": (
                f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg-ai/providers/"
                "Microsoft.CognitiveServices/accounts/not-search"
            ),
        }
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [assignment],
                    {
                        definition_id: _builtin_definition(
                            policy_id,
                            "1.0.1",
                        )
                    },
                    states=[correct_state, wrong_definition, wrong_resource],
                )
            ),
            "search-any-public",
        )
        self.assertEqual("CONFIGURED_UNIVERSAL_DENY", decision["decision_state"])
        self.assertEqual(1, len(decision["policy_state_evidence"]))

    def test_unreadable_exemptions_prevent_false_assurance_but_states_do_not(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        base = _snapshot(
            [_assignment("network-deny", definition_id)],
            {
                definition_id: _builtin_definition(
                    policy_id,
                    "3.3.0",
                )
            },
        )
        exemptions_unreadable = copy.deepcopy(base)
        exemptions_unreadable["coverage_gaps"] = [
            {
                "component": "Azure Policy Exemptions",
                "scope": SUBSCRIPTION_SCOPE,
                "error_code": "AuthorizationFailed",
            }
        ]
        uncertain = _decision(
            build_policy_decisions(exemptions_unreadable),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE",
            uncertain["decision_state"],
        )
        self.assertEqual("UNKNOWN", uncertain["status"])
        self.assertIsNone(uncertain["would_deny"])

        states_unreadable = copy.deepcopy(base)
        states_unreadable["coverage_gaps"] = [
            {
                "component": "Azure Policy States",
                "scope": SUBSCRIPTION_SCOPE,
                "error_code": "AuthorizationFailed",
            }
        ]
        configured = _decision(
            build_policy_decisions(states_unreadable),
            "aiservices-unrestricted-public",
        )
        self.assertEqual("CONFIGURED_UNIVERSAL_DENY", configured["decision_state"])
        self.assertIs(True, configured["would_deny"])
        self.assertFalse(configured["policy_state_complete"])

    def test_version_conflict_and_targeted_modify_cannot_prove_universal_block(self):
        network_id = POLICY_IDS["network_restrict"]
        network_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{network_id}"
        )
        pinned = _assignment("pinned", network_definition_id)
        pinned["properties"]["effectiveDefinitionVersion"] = "3.2.0"
        version_decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [pinned],
                    {
                        network_definition_id: _builtin_definition(
                            network_id,
                            "3.3.0",
                        )
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            version_decision["decision_state"],
        )
        self.assertIsNone(version_decision["would_deny"])

        initiative_id = (
            f"{SUBSCRIPTION_SCOPE}/providers/Microsoft.Authorization/"
            "policySetDefinitions/versioned-baseline"
        )
        initiative = {
            "id": initiative_id,
            "type": "Microsoft.Authorization/policySetDefinitions",
            "properties": {
                "policyType": "Custom",
                "version": "1.0.0",
                "policyDefinitions": [
                    {
                        "policyDefinitionId": network_definition_id,
                        "policyDefinitionReferenceId": "network",
                        "definitionVersion": "3.2.0",
                        "parameters": {
                            "effect": {"value": "Deny"},
                        },
                    }
                ],
            },
        }
        member_version_decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [_assignment("versioned-initiative", initiative_id)],
                    {
                        initiative_id: initiative,
                        network_definition_id: _builtin_definition(
                            network_id,
                            "3.3.0",
                        ),
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            member_version_decision["decision_state"],
        )
        self.assertIsNone(member_version_decision["would_deny"])

        deny_id = POLICY_IDS["public_disable_legacy"]
        modify_id = POLICY_IDS["public_disable_modify"]
        deny_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{deny_id}"
        )
        modify_definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{modify_id}"
        )
        resource_group_scope = f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg-ai"
        targeted_modify = _assignment(
            "targeted-modify",
            modify_definition_id,
            scope=resource_group_scope,
            parameters={"effect": {"value": "Modify"}},
        )
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [
                        _assignment("deny", deny_definition_id),
                        targeted_modify,
                    ],
                    {
                        deny_definition_id: _builtin_definition(
                            deny_id,
                            "3.1.0",
                        ),
                        modify_definition_id: _builtin_definition(
                            modify_id,
                            "3.0.0",
                        ),
                    },
                )
            ),
            "openai-any-public",
        )
        self.assertEqual("DENY_AND_MODIFY_CONFIGURED", decision["decision_state"])
        self.assertIsNone(decision["would_deny"])


if __name__ == "__main__":
    unittest.main()
