import copy
import unittest

from aixsec.assessment.policy import (
    POLICY_IDS,
    POTENTIAL,
    build_policy_decisions,
    build_policy_evidence,
    effect_at_location,
    enablement_semantics,
    policy_rule_profile,
    rule_applicability,
)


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
    # A scan reads assignments and exemptions at each subscription; atScope() reads (the older collector's shape)
    # leave gaps at other scopes to decide whether exemptions were read completely.
    reads = [
        {
            "component": component,
            "scope": SUBSCRIPTION_SCOPE,
            "url": f"https://management.azure.com{SUBSCRIPTION_SCOPE}/providers/Microsoft.Authorization/{kind}?$filter=atScope()",
            "complete": True,
        }
        for component, kind in (("Azure Policy Assignments", "policyAssignments"), ("Azure Policy Exemptions", "policyExemptions"))
    ]
    return {
        "metadata": {"generated_at": "2026-12-16T00:00:00Z"},
        "subscriptions": [
            {
                "subscriptionId": SUBSCRIPTION_ID,
                "displayName": "Synthetic subscription",
            }
        ],
        "resources": resources or [],
        "sources": reads,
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
                "scope": (
                    f"{SUBSCRIPTION_ID},"
                    "22222222-2222-2222-2222-222222222222"
                ),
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

    def test_exemption_gap_only_affects_relevant_deny_claims(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        )
        audit_assignment = _assignment(
            "network-audit",
            definition_id,
            parameters={"effect": {"value": "Audit"}},
        )
        snapshot = _snapshot(
            [audit_assignment],
            {
                definition_id: _builtin_definition(
                    policy_id,
                    "3.3.0",
                )
            },
        )
        snapshot["subscriptions"][0][
            "managementGroupAncestorsChain"
        ] = [{"name": "linked"}]
        snapshot["coverage_gaps"] = [
            {
                "component": "Azure Policy Exemptions",
                "scope": (
                    "/providers/Microsoft.Management/"
                    "managementGroups/linked"
                ),
                "error_code": "FilterNotFound",
            }
        ]
        audit = _decision(
            build_policy_decisions(snapshot),
            "aiservices-unrestricted-public",
        )
        self.assertEqual("NON_BLOCKING_CONTROL_ONLY", audit["decision_state"])
        self.assertEqual("REVIEW", audit["status"])

        no_trace = copy.deepcopy(snapshot)
        no_trace["policy"]["assignments"] = []
        no_trace["policy"]["definitions"] = {}
        absent = _decision(
            build_policy_decisions(no_trace),
            "aiservices-unrestricted-public",
        )
        self.assertEqual("NO_DENY_EVIDENCE", absent["decision_state"])
        self.assertEqual("REVIEW", absent["status"])

        deny = copy.deepcopy(snapshot)
        deny["policy"]["assignments"][0]["properties"][
            "parameters"
        ] = {"effect": {"value": "Deny"}}
        uncertain = _decision(
            build_policy_decisions(deny),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE",
            uncertain["decision_state"],
        )
        self.assertEqual("UNKNOWN", uncertain["status"])

        unrelated = copy.deepcopy(deny)
        unrelated["coverage_gaps"][0]["scope"] = (
            "/providers/Microsoft.Management/"
            "managementGroups/unrelated"
        )
        configured = _decision(
            build_policy_decisions(unrelated),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            configured["decision_state"],
        )

        complete_subscription_list = copy.deepcopy(deny)
        complete_subscription_list["sources"] = [
            {
                "component": "Azure Policy Exemptions",
                "scope": SUBSCRIPTION_SCOPE,
                "url": (
                    f"https://management.azure.com{SUBSCRIPTION_SCOPE}/"
                    "providers/Microsoft.Authorization/"
                    "policyExemptions?api-version=2022-07-01-preview"
                ),
                "complete": True,
            }
        ]
        configured = _decision(
            build_policy_decisions(
                complete_subscription_list
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            configured["decision_state"],
        )

    def test_unreadable_policy_definition_is_scoped_and_not_dropped(
        self,
    ):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/"
            f"policyDefinitions/{policy_id}"
        )
        subscription = _decision(
            build_policy_decisions(
                _snapshot(
                    [_assignment("missing", definition_id)],
                    {},
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "UNKNOWN_PARTIAL_EVIDENCE",
            subscription["decision_state"],
        )
        self.assertEqual("UNKNOWN", subscription["status"])

        resource_group_scope = (
            f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg"
        )
        targeted = _decision(
            build_policy_decisions(
                _snapshot(
                    [
                        _assignment(
                            "missing",
                            definition_id,
                            scope=resource_group_scope,
                        )
                    ],
                    {},
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual(
            "UNKNOWN",
            targeted["status"],
        )

        initiative_id = (
            f"{SUBSCRIPTION_SCOPE}/providers/"
            "Microsoft.Authorization/policySetDefinitions/set"
        )
        initiative = {
            "id": initiative_id,
            "type": (
                "Microsoft.Authorization/"
                "policySetDefinitions"
            ),
            "properties": {
                "policyDefinitions": [
                    {
                        "policyDefinitionId": definition_id,
                        "policyDefinitionReferenceId": "network",
                    }
                ]
            },
        }
        missing_member = _decision(
            build_policy_decisions(
                _snapshot(
                    [_assignment("set", initiative_id)],
                    {initiative_id: initiative},
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "UNKNOWN_PARTIAL_EVIDENCE",
            missing_member["decision_state"],
        )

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

    def test_scoped_policy_effect_and_version_overrides_do_not_prove_universal(
        self,
    ):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = (
            f"/providers/Microsoft.Authorization/"
            f"policyDefinitions/{policy_id}"
        )
        definition = _builtin_definition(
            policy_id,
            "3.3.0",
        )
        for override in (
            {
                "kind": "policyEffect",
                "value": "Audit",
                "selectors": [
                    {
                        "kind": "resourceLocation",
                        "in": ["eastus"],
                    }
                ],
            },
            {
                "kind": "definitionVersion",
                "value": "3.4.0",
                "selectors": [
                    {
                        "kind": "resourceLocation",
                        "in": ["eastus"],
                    }
                ],
            },
        ):
            assignment = _assignment(
                "scoped-override",
                definition_id,
            )
            assignment["properties"]["overrides"] = [
                override
            ]
            decision = _decision(
                build_policy_decisions(
                    _snapshot(
                        [assignment],
                        {definition_id: definition},
                    )
                ),
                "aiservices-unrestricted-public",
            )
            self.assertEqual(
                "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT",
                decision["decision_state"],
            )
            self.assertEqual("REVIEW", decision["status"])
            self.assertIsNone(decision["would_deny"])
            self.assertEqual(
                "scoped",
                decision["traces"][0]["effect"],
            )

        not_enforced = _assignment(
            "not-enforced",
            definition_id,
        )
        not_enforced["properties"]["enforcementMode"] = (
            "DoNotEnforce"
        )
        not_enforced["properties"]["overrides"] = [
            {
                "kind": "policyEffect",
                "value": "Audit",
                "selectors": [
                    {
                        "kind": "resourceLocation",
                        "in": ["eastus"],
                    }
                ],
            }
        ]
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [not_enforced],
                    {definition_id: definition},
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "NON_BLOCKING_CONTROL_ONLY",
            decision["decision_state"],
        )

    def test_unresolved_effect_is_not_labeled_nonblocking(
        self,
    ):
        policy_id = POLICY_IDS["network_restrict"]
        member_id = (
            f"/providers/Microsoft.Authorization/"
            f"policyDefinitions/{policy_id}"
        )
        initiative_id = (
            f"{SUBSCRIPTION_SCOPE}/providers/"
            "Microsoft.Authorization/policySetDefinitions/"
            "unresolved-effect"
        )
        initiative = {
            "id": initiative_id,
            "type": (
                "Microsoft.Authorization/"
                "policySetDefinitions"
            ),
            "properties": {
                "parameters": {},
                "policyDefinitions": [
                    {
                        "policyDefinitionId": member_id,
                        "policyDefinitionReferenceId": "network",
                        "parameters": {
                            "effect": {
                                "value": (
                                    "[parameters('missingEffect')]"
                                )
                            }
                        },
                    }
                ],
            },
        }
        decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [_assignment("set", initiative_id)],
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
        self.assertEqual(
            "UNKNOWN_EFFECT_OVERRIDE",
            decision["decision_state"],
        )
        self.assertEqual("UNKNOWN", decision["status"])

        resolved_assignment = _assignment(
            "resolved-set",
            initiative_id,
        )
        resolved_assignment["properties"]["overrides"] = [
            {
                "kind": "policyEffect",
                "value": "Deny",
                "selectors": [
                    {
                        "kind": (
                            "policyDefinitionReferenceId"
                        ),
                        "in": ["network"],
                    }
                ],
            }
        ]
        resolved = _decision(
            build_policy_decisions(
                _snapshot(
                    [resolved_assignment],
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
        self.assertEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            resolved["decision_state"],
        )

        direct = _assignment("direct", member_id)
        direct["properties"]["overrides"] = [
            {
                "kind": "policyEffect",
                "value": "Audit",
                "selectors": [
                    {
                        "kind": "resourceLocation",
                        "in": ["eastus"],
                        "notIn": ["westus"],
                    }
                ],
            }
        ]
        malformed_override = _decision(
            build_policy_decisions(
                _snapshot(
                    [direct],
                    {
                        member_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        )
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "UNKNOWN_EFFECT_OVERRIDE",
            malformed_override["decision_state"],
        )

        narrow = copy.deepcopy(direct)
        narrow_scope = (
            f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg"
        )
        narrow["id"] = (
            f"{narrow_scope}/providers/"
            "Microsoft.Authorization/policyAssignments/direct"
        )
        narrow["properties"]["scope"] = narrow_scope
        narrow["observedAtScopes"] = [narrow_scope]
        narrow_decision = _decision(
            build_policy_decisions(
                _snapshot(
                    [narrow],
                    {
                        member_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        )
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual(
            "UNKNOWN",
            narrow_decision["status"],
        )

        independent = _assignment("independent", member_id)
        preserved = _decision(
            build_policy_decisions(
                _snapshot(
                    [independent, direct],
                    {
                        member_id: _builtin_definition(
                            policy_id,
                            "3.3.0",
                        )
                    },
                )
            ),
            "aiservices-unrestricted-public",
        )
        self.assertEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            preserved["decision_state"],
        )

    def test_member_and_location_override_targeting_is_preserved(
        self,
    ):
        policy_id = POLICY_IDS["network_restrict"]
        member_id = (
            f"/providers/Microsoft.Authorization/"
            f"policyDefinitions/{policy_id}"
        )
        initiative_id = (
            f"{SUBSCRIPTION_SCOPE}/providers/"
            "Microsoft.Authorization/policySetDefinitions/"
            "member-targeting"
        )
        initiative = {
            "id": initiative_id,
            "type": (
                "Microsoft.Authorization/"
                "policySetDefinitions"
            ),
            "properties": {
                "policyDefinitions": [
                    {
                        "policyDefinitionId": member_id,
                        "policyDefinitionReferenceId": "network",
                        "parameters": {
                            "effect": {"value": "Deny"}
                        },
                    }
                ]
            },
        }
        assignment = _assignment("set", initiative_id)
        assignment["properties"]["overrides"] = [
            {
                "kind": "policyEffect",
                "value": "Audit",
                "selectors": [
                    {
                        "kind": (
                            "policyDefinitionReferenceId"
                        ),
                        "in": ["unrelated"],
                    }
                ],
            }
        ]
        unrelated = _decision(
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
        self.assertEqual(
            "CONFIGURED_UNIVERSAL_DENY",
            unrelated["decision_state"],
        )

        assignment["properties"]["overrides"][0][
            "selectors"
        ] = [
            {
                "kind": "policyDefinitionReferenceId",
                "in": ["network"],
            },
            {
                "kind": "resourceLocation",
                "notIn": ["westus"],
            },
        ]
        scoped = _decision(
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
        self.assertEqual(
            "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT",
            scoped["decision_state"],
        )

    def test_scoped_overrides_remain_scoped_in_supporting_and_model_decisions(
        self,
    ):
        override = {
            "kind": "policyEffect",
            "value": "Audit",
            "selectors": [
                {
                    "kind": "resourceLocation",
                    "in": ["eastus"],
                }
            ],
        }
        local_id = POLICY_IDS["local_auth"]
        local_definition_id = (
            f"/providers/Microsoft.Authorization/"
            f"policyDefinitions/{local_id}"
        )
        local_assignment = _assignment(
            "local-auth",
            local_definition_id,
        )
        local_assignment["properties"]["overrides"] = [
            override
        ]

        model_id = POLICY_IDS["approved_models"]
        model_definition_id = (
            f"/providers/Microsoft.Authorization/"
            f"policyDefinitions/{model_id}"
        )
        model_assignment = _assignment(
            "models",
            model_definition_id,
            parameters={
                "effect": {"value": "Deny"},
                "allowedPublishers": {
                    "value": ["Microsoft"]
                },
                "allowedAssetIds": {"value": []},
            },
        )
        model_assignment["properties"]["overrides"] = [
            override
        ]
        decisions = build_policy_decisions(
            _snapshot(
                [local_assignment, model_assignment],
                {
                    local_definition_id: _builtin_definition(
                        local_id,
                        "1.1.0",
                    ),
                    model_definition_id: _builtin_definition(
                        model_id,
                        "1.0.2",
                        parameters={
                            "effect": {
                                "type": "String",
                                "defaultValue": "Deny",
                            },
                            "allowedPublishers": {
                                "type": "Array",
                                "defaultValue": [],
                            },
                            "allowedAssetIds": {
                                "type": "Array",
                                "defaultValue": [],
                            },
                        },
                    ),
                },
            )
        )
        local = _decision(decisions, "local-auth")
        model = _decision(decisions, "approved-models")
        self.assertEqual(
            "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT",
            local["decision_state"],
        )
        self.assertEqual(
            "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT",
            model["decision_state"],
        )


ACCOUNT_TYPE = "Microsoft.CognitiveServices/accounts"
SEARCH_TYPE = "Microsoft.Search/searchServices"


def _resource(name, resource_type, *, kind=None, location="eastus", group="rg-ai", subscription=SUBSCRIPTION_ID):
    return {
        "id": f"/subscriptions/{subscription}/resourceGroups/{group}/providers/{resource_type}/{name}",
        "name": name,
        "type": resource_type,
        "kind": kind,
        "location": location,
        "subscriptionId": subscription,
        "properties": {"publicNetworkAccess": "Enabled"},
    }


def _state(assignment, definition_id, resource_id, state="NonCompliant"):
    return {
        "subscriptionId": SUBSCRIPTION_ID,
        "resourceId": resource_id,
        "policyAssignmentId": assignment["id"],
        "policyDefinitionId": definition_id,
        "policyDefinitionReferenceId": "",
        "complianceState": state,
    }


class PolicyPrecisionTests(unittest.TestCase):
    def test_records_from_a_rule_covering_accounts_and_search_count_once_per_service(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        assignment = _assignment("network-audit", definition_id, parameters={"effect": {"value": "Audit"}})
        resources = [
            _resource("foundry-a", ACCOUNT_TYPE, kind="AIServices"),
            _resource("foundry-b", ACCOUNT_TYPE, kind="AIServices"),
            _resource("foundry-c", ACCOUNT_TYPE, kind="AIServices"),
            _resource("search-a", SEARCH_TYPE),
        ]
        unknown_kind = f"{SUBSCRIPTION_SCOPE}/resourceGroups/rg-ai/providers/{ACCOUNT_TYPE}/not-in-inventory"
        states = [_state(assignment, definition_id, item["id"]) for item in resources]
        states.append(_state(assignment, definition_id, unknown_kind))
        # Child resources, look-alike types and records whose subscription disagrees with the resource are not counted.
        states.append(_state(assignment, definition_id, resources[0]["id"] + "/projects/proj"))
        states.append(_state(assignment, definition_id, resources[0]["id"].replace("/accounts/", "/accountsPreview/")))
        states.append({**_state(assignment, definition_id, resources[1]["id"]), "subscriptionId": "22222222-2222-2222-2222-222222222222"})
        decisions = build_policy_decisions(
            _snapshot(
                [assignment],
                {definition_id: _builtin_definition(policy_id, "3.3.0")},
                states=states,
                resources=resources,
            )
        )

        def records(scenario):
            return sorted(item["resourceId"].rsplit("/", 1)[-1] for item in _decision(decisions, scenario)["policy_state_evidence"])

        self.assertEqual(["foundry-a", "foundry-b", "foundry-c"], records("aiservices-unrestricted-public"))
        self.assertEqual([], records("openai-unrestricted-public"))
        self.assertEqual(["search-a"], records("search-unrestricted-public"))

    def test_lowercased_member_reference_counts_only_when_one_member_has_those_letters(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"

        def evidence(references):
            initiative_id = f"{SUBSCRIPTION_SCOPE}/providers/Microsoft.Authorization/policySetDefinitions/baseline"
            initiative = {
                "id": initiative_id,
                "type": "Microsoft.Authorization/policySetDefinitions",
                "properties": {
                    "policyDefinitions": [
                        {"policyDefinitionId": definition_id, "policyDefinitionReferenceId": reference}
                        for reference in references
                    ]
                },
            }
            assignment = _assignment("baseline", initiative_id, parameters={"effect": {"value": "Audit"}})
            foundry = _resource("foundry-a", ACCOUNT_TYPE, kind="AIServices")
            state = {
                **_state(assignment, definition_id, foundry["id"]),
                "policySetDefinitionId": initiative_id,
                "policyDefinitionReferenceId": references[0].lower(),
            }
            decisions = build_policy_decisions(
                _snapshot(
                    [assignment],
                    {definition_id: _builtin_definition(policy_id, "3.3.0"), initiative_id: initiative},
                    states=[state],
                    resources=[foundry],
                )
            )
            return _decision(decisions, "aiservices-unrestricted-public")["policy_state_evidence"]

        self.assertEqual(1, len(evidence(["NetworkAccess"])))
        self.assertEqual([], evidence(["Network", "NETWORK"]))

    def test_enroll_mode_deny_is_not_a_universal_block(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        assignment = _assignment("network-enroll", definition_id)
        assignment["properties"]["enforcementMode"] = "Enroll"
        decision = _decision(
            build_policy_decisions(
                _snapshot([assignment], {definition_id: _builtin_definition(policy_id, "3.3.0")})
            ),
            "aiservices-unrestricted-public",
        )
        self.assertNotEqual("CONFIGURED_UNIVERSAL_DENY", decision["decision_state"])
        self.assertIsNot(True, decision["would_deny"])

    def test_management_group_assignment_seen_from_an_upper_case_subscription_scope_still_counts(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        subscription = "abcdef12-3456-7890-abcd-ef1234567890"
        assignment = _assignment(
            "root-deny",
            definition_id,
            scope="/providers/Microsoft.Management/managementGroups/corp-root",
        )
        assignment["observedAtScopes"] = [f"/subscriptions/{subscription.upper()}"]
        snapshot = _snapshot([assignment], {definition_id: _builtin_definition(policy_id, "3.3.0")})
        snapshot["subscriptions"] = [{"subscriptionId": subscription, "displayName": "Mixed case"}]
        for read in snapshot["sources"]:
            read["scope"] = f"/subscriptions/{subscription.upper()}"
        decision = _decision(build_policy_decisions(snapshot), "aiservices-unrestricted-public")
        self.assertEqual("CONFIGURED_UNIVERSAL_DENY", decision["decision_state"])

    def test_deny_is_not_called_universal_when_no_exemption_read_was_recorded(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        snapshot = _snapshot([_assignment("network-deny", definition_id)], {definition_id: _builtin_definition(policy_id, "3.3.0")})
        snapshot["sources"] = [item for item in snapshot["sources"] if item["component"] != "Azure Policy Exemptions"]
        decision = _decision(build_policy_decisions(snapshot), "aiservices-unrestricted-public")
        self.assertEqual("CONFIGURED_DENY_EXEMPTIONS_UNREADABLE", decision["decision_state"])
        self.assertEqual("UNKNOWN", decision["status"])

    def test_if_not_exists_rule_with_a_property_condition_is_only_potentially_applicable(self):
        rule = {
            "allOf": [
                {"field": "type", "equals": ACCOUNT_TYPE},
                {"field": "Microsoft.CognitiveServices/accounts/publicNetworkAccess", "notEquals": "Disabled"},
            ]
        }
        account = {"type": ACCOUNT_TYPE, "name": "foundry-a", "kind": "AIServices", "location": "eastus"}
        search = {"type": SEARCH_TYPE, "name": "search-a", "location": "eastus"}
        self.assertEqual(POTENTIAL, rule_applicability(rule, "AuditIfNotExists", account, {}))
        self.assertIs(True, rule_applicability(rule, "Audit", account, {}))
        self.assertIs(False, rule_applicability(rule, "AuditIfNotExists", search, {}))
        # With the effect not settled, both of Microsoft's applicability modes must agree.
        self.assertEqual(POTENTIAL, rule_applicability(rule, "scoped", account, {}))
        self.assertIs(False, rule_applicability(rule, "", search, {}))

    def test_location_list_parameter_decides_which_accounts_a_deploy_rule_selects(self):
        rule = {
            "allOf": [
                {"field": "type", "equals": ACCOUNT_TYPE},
                {
                    "anyOf": [
                        {"value": "[first(parameters('resourceLocationList'))]", "equals": "*"},
                        {"field": "location", "in": "[parameters('resourceLocationList')]"},
                    ]
                },
            ]
        }
        west = {"type": ACCOUNT_TYPE, "name": "a", "location": "West Europe"}
        east = {"type": ACCOUNT_TYPE, "name": "b", "location": "eastus"}
        unknown = {"type": ACCOUNT_TYPE, "name": "c"}
        listed = {"resourceLocationList": ["westeurope"]}
        self.assertIs(True, rule_applicability(rule, "DeployIfNotExists", west, listed))
        self.assertIs(False, rule_applicability(rule, "DeployIfNotExists", east, listed))
        self.assertIsNone(rule_applicability(rule, "DeployIfNotExists", unknown, listed))
        self.assertIs(True, rule_applicability(rule, "DeployIfNotExists", east, {"resourceLocationList": ["*"]}))
        self.assertIsNone(rule_applicability(rule, "DeployIfNotExists", east, {}))

    def test_rule_keywords_are_read_in_any_case(self):
        rule = {
            "AllOf": [
                {"Field": "type", "EQUALS": ACCOUNT_TYPE},
                {"AnyOf": [{"field": "kind", "equals": "OpenAI"}, {"field": "kind", "equals": "AIServices"}]},
                {"field": "Microsoft.CognitiveServices/accounts/disableLocalAuth", "notequals": True},
            ]
        }
        foundry = {"type": ACCOUNT_TYPE, "name": "foundry-a", "kind": "AIServices", "location": "eastus"}
        speech = {"type": ACCOUNT_TYPE, "name": "speech-a", "kind": "SpeechServices", "location": "eastus"}
        search = {"type": SEARCH_TYPE, "name": "search-a", "location": "eastus"}
        self.assertIs(True, rule_applicability(rule, "Modify", foundry, {}))
        self.assertIs(False, rule_applicability(rule, "Modify", speech, {}))
        self.assertIs(False, rule_applicability(rule, "Modify", search, {}))
        definition = {
            "id": "/subscriptions/x/providers/Microsoft.Authorization/policyDefinitions/custom-keys",
            "properties": {"policyType": "Custom", "policyRule": {"if": rule, "then": {"effect": "modify"}}},
        }
        self.assertEqual([ACCOUNT_TYPE.lower()], policy_rule_profile(definition)["resource_types"])

    def test_a_negated_condition_azure_does_not_consider_never_takes_a_resource_out_of_scope(self):
        # Microsoft: other conditions are treated as true, or false when negated, so a not around a tag or
        # resource group condition leaves the resource applicable; only an IfNotExists effect reads them.
        rule = {
            "allOf": [
                {"field": "type", "equals": ACCOUNT_TYPE},
                {"field": "Microsoft.CognitiveServices/accounts/disableLocalAuth", "notEquals": True},
                {
                    "not": {
                        "AnyOf": [
                            {"field": "[concat('tags[', parameters('tagName'), ']')]", "equals": "true"},
                            {"value": "[resourceGroup().tags[parameters('tagName')]]", "equals": "true"},
                        ]
                    }
                },
                {"not": {"not": {"field": "tags['owner']", "exists": "true"}}},
            ]
        }
        account = {"type": ACCOUNT_TYPE, "name": "foundry-a", "kind": "AIServices", "location": "eastus"}
        search = {"type": SEARCH_TYPE, "name": "search-a", "location": "eastus"}
        for effect in ("Modify", "Deny", "Audit"):
            self.assertIs(True, rule_applicability(rule, effect, account, {"tagName": "skip"}), effect)
            self.assertIs(False, rule_applicability(rule, effect, search, {"tagName": "skip"}), effect)
        self.assertEqual(POTENTIAL, rule_applicability(rule, "DeployIfNotExists", account, {"tagName": "skip"}))

    def test_a_condition_with_the_same_keyword_twice_is_left_unknown(self):
        rule = {"allOf": [{"field": "type", "equals": ACCOUNT_TYPE}, {"field": "kind", "equals": "OpenAI", "Equals": "AIServices"}]}
        account = {"type": ACCOUNT_TYPE, "name": "foundry-a", "kind": "AIServices", "location": "eastus"}
        self.assertIsNone(rule_applicability(rule, "DeployIfNotExists", account, {}))

    def test_location_override_effect_is_settled_only_where_overrides_agree(self):
        policy_id = POLICY_IDS["network_restrict"]
        definition_id = f"/providers/Microsoft.Authorization/policyDefinitions/{policy_id}"
        assignment = _assignment("network-by-region", definition_id, parameters={"effect": {"value": "Audit"}})
        assignment["properties"]["overrides"] = [
            {"kind": "policyEffect", "value": "Deny", "selectors": [{"kind": "resourceLocation", "in": ["westeurope"]}]},
            {"kind": "policyEffect", "value": "Disabled", "selectors": [{"kind": "resourceLocation", "notIn": ["eastus", "westeurope"]}]},
        ]
        trace = build_policy_evidence(
            _snapshot([assignment], {definition_id: _builtin_definition(policy_id, "3.3.0")})
        )["traces"][0]
        self.assertEqual("scoped", trace["effect"])
        self.assertEqual(("Deny", None), effect_at_location(trace, "West Europe"))
        self.assertEqual(("Audit", None), effect_at_location(trace, "eastus"))
        self.assertEqual(("Disabled", None), effect_at_location(trace, "northeurope"))
        self.assertIsNone(effect_at_location(trace, None)[0])

        assignment["properties"]["overrides"].append(
            {"kind": "policyEffect", "value": "Audit", "selectors": [{"kind": "resourceLocation", "in": ["westeurope"]}]}
        )
        trace = build_policy_evidence(
            _snapshot([assignment], {definition_id: _builtin_definition(policy_id, "3.3.0")})
        )["traces"][0]
        effect, why = effect_at_location(trace, "westeurope")
        self.assertIsNone(effect)
        self.assertIn("different effects", why)


def _enablement_definition(rule_if, details, *, effects=("AuditIfNotExists", "Disabled"), mode="All"):
    return {
        "id": "/providers/Microsoft.Management/managementGroups/root/providers/Microsoft.Authorization/policyDefinitions/x",
        "properties": {
            "policyType": "Custom",
            "mode": mode,
            "parameters": {"effect": {"type": "String", "allowedValues": list(effects), "defaultValue": effects[0]}},
            "policyRule": {"if": rule_if, "then": {"effect": "[parameters('effect')]", "details": details}},
        },
    }


SUBSCRIPTIONS = {"field": "type", "equals": "Microsoft.Resources/subscriptions"}
WORKSPACES = {"field": "type", "equals": "Microsoft.OperationalInsights/workspaces"}
STANDARD = {"field": "Microsoft.Security/pricings/pricingTier", "equals": "Standard"}


def _pricing_details(name="AI", **extra):
    return {"type": "Microsoft.Security/pricings", "name": name, "existenceScope": "subscription", "existenceCondition": STANDARD, **extra}


def _solution_details(workspace="[field('id')]"):
    return {
        "type": "Microsoft.OperationsManagement/solutions",
        "existenceCondition": {"allOf": [
            {"field": "Microsoft.OperationsManagement/solutions/plan.product", "equals": "OMSGallery/SecurityInsights"},
            {"field": "Microsoft.OperationsManagement/solutions/workspaceResourceId", "equals": workspace},
        ]},
    }


class EnablementSemanticsTests(unittest.TestCase):
    """Defender plan and Sentinel requirements are recognized from the rule itself, never from names."""

    def test_a_defender_plan_rule_requires_a_resolved_plan_standard_tier_and_subscription_scope(self):
        self.assertEqual(
            enablement_semantics(_enablement_definition(SUBSCRIPTIONS, _pricing_details("CloudPosture"))),
            {"control": "defender-cspm", "plan": "CloudPosture", "level": "subscription", "mechanism": "pricing", "extra": [], "effects": ["auditifnotexists", "disabled"]},
        )
        for definition in (
            _enablement_definition(SUBSCRIPTIONS, _pricing_details("[parameters('planName')]")),
            _enablement_definition(SUBSCRIPTIONS, _pricing_details("VirtualMachines")),
            _enablement_definition(SUBSCRIPTIONS, _pricing_details("A I")),
            _enablement_definition({"anyOf": [SUBSCRIPTIONS, {"field": "name", "equals": "test"}]}, _pricing_details()),
            _enablement_definition({"field": "type", "equals": "Microsoft.Resources/subscriptions/resourceGroups"}, _pricing_details()),
            _enablement_definition(SUBSCRIPTIONS, {**_pricing_details(), "existenceCondition": {"field": "Microsoft.Security/pricings/pricingTier", "equals": "Free"}}),
            _enablement_definition(SUBSCRIPTIONS, _pricing_details(), mode="Indexed"),
            _enablement_definition(SUBSCRIPTIONS, _pricing_details(), effects=("Audit", "Deny")),
            # A DeployIfNotExists template must deploy that same plan at Standard.
            _enablement_definition(SUBSCRIPTIONS, _pricing_details(deployment={"properties": {"template": {"resources": [
                {"type": "Microsoft.Security/pricings", "name": "CloudPosture", "properties": {"pricingTier": "Standard"}},
            ]}}}), effects=("DeployIfNotExists", "Disabled")),
        ):
            self.assertIsNone(enablement_semantics(definition))

    def test_pricing_template_parameters_are_distinct_from_assignment_parameters(self):
        def check(value):
            deployment = {"location": "westeurope", "properties": {
                "parameters": {"target": {"value": value}},
                "template": {"resources": [{
                    "type": "Microsoft.Security/pricings", "name": "[parameters('target')]",
                    "properties": {"pricingTier": "Standard"},
                }]},
            }}
            details = _pricing_details("[parameters('plan')]", deploymentScope="subscription", deployment=deployment)
            definition = _enablement_definition(SUBSCRIPTIONS, details, effects=("DeployIfNotExists",))
            return enablement_semantics(definition, {"plan": "AI", "target": "AI"})

        self.assertEqual(check("[parameters('plan')]")["plan"], "AI")
        for value in ("CloudPosture", "[parameters('missing')]", None):
            self.assertIsNone(check(value))

    def test_sentinel_deployment_must_bind_to_the_evaluated_workspace(self):
        def check(resource, binding="[field('id')]", **overrides):
            details = _solution_details() if resource["type"].endswith("/solutions") else {
                "type": "Microsoft.SecurityInsights/onboardingStates", "name": "default",
            }
            details["deployment"] = {"properties": {
                "parameters": {
                    "workspace": {"value": binding},
                    "wsName": {"value": "[field('name')]"},
                },
                "template": {"resources": [resource]},
            }}
            details.update(overrides)
            return enablement_semantics(_enablement_definition(WORKSPACES, details, effects=("DeployIfNotExists",)))

        onboard = {"type": "Microsoft.SecurityInsights/onboardingStates", "name": "default", "scope": "[parameters('workspace')]"}
        solution = {
            "type": "Microsoft.OperationsManagement/solutions", "plan": {"product": "OMSGallery/SecurityInsights"},
            "name": "[concat('SecurityInsights(', parameters('wsName'), ')')]",
            "properties": {"workspaceResourceId": "[parameters('workspace')]"},
        }
        for resource in (onboard, solution):
            self.assertEqual(check(resource)["control"], "sentinel")
            self.assertIsNone(check(resource, "/subscriptions/other/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/other"))
            self.assertIsNone(check(resource, "[parameters('workspace')]"))
            self.assertIsNone(check({**resource, "condition": False}))
            self.assertIsNone(check(resource, resourceGroupName="other"))
        self.assertIsNone(check({**solution, "properties": {}}))
        self.assertIsNone(check({**solution, "name": "SecurityInsights(other)"}))
        self.assertIsNone(check({**onboard, "name": "other"}))
        self.assertIsNone(check({**onboard, "scope": None}))
        by_name = "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspace'))]"
        self.assertEqual(check({**onboard, "scope": by_name}, "[field('name')]")["control"], "sentinel")
        self.assertIsNone(check({**onboard, "scope": by_name}, "other"))
        relative = "[concat('Microsoft.OperationalInsights/workspaces/', parameters('workspace'))]"
        self.assertEqual(check({**onboard, "scope": relative}, "[field('name')]")["control"], "sentinel")
        self.assertIsNone(check({**solution, "properties": {"workspaceResourceId": relative}}, "[field('name')]"))
        self.assertIsNone(check({**solution, "plan": {"product": "omsgallery/securityinsights"}}))
        self.assertIsNone(check({**onboard, "scope": "[field('id')]"}))

    def test_sentinel_is_recognized_from_the_workspace_onboarding_state_or_a_solution_for_that_same_workspace(self):
        onboarding = enablement_semantics(_enablement_definition(WORKSPACES, {"type": "Microsoft.SecurityInsights/onboardingStates", "name": "default"}))
        self.assertEqual((onboarding["control"], onboarding["mechanism"], onboarding["extra"]), ("sentinel", "onboarding-state", []))
        solution = enablement_semantics(_enablement_definition(WORKSPACES, _solution_details()))
        self.assertEqual((solution["control"], solution["mechanism"]), ("sentinel", "sentinel-solution"))
        for definition in (
            _enablement_definition(WORKSPACES, {"type": "Microsoft.SecurityInsights/onboardingStates", "name": "other"}),
            # A solution for some other workspace doesn't onboard the evaluated one.
            _enablement_definition(WORKSPACES, _solution_details("[parameters('workspaceId')]")),
            _enablement_definition(WORKSPACES, {**_solution_details(), "existenceCondition": _solution_details()["existenceCondition"]["allOf"][0]}),
            _enablement_definition(WORKSPACES, {"type": "Microsoft.Insights/diagnosticSettings"}),
        ):
            self.assertIsNone(enablement_semantics(definition))


if __name__ == "__main__":
    unittest.main()
