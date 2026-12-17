from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from ..network import resource_network_posture


POLICY_IDS = {
    "network_restrict": "037eea7a-bd0a-46c5-9a66-03aea78705d3",
    "public_disable_modify": "47ba1dd7-28d9-4b07-a8d5-9813bed64e0c",
    "public_disable_legacy": "0725b4dd-7e76-479c-a735-68e7ee23d5ca",
    "local_auth": "71ef260a-8f18-47b7-abcb-62d0673d94dc",
    "model_eligibility": "8791d062-ba96-4c34-b604-8538f7e30ca0",
    "approved_models": "aafe3651-cb78-4f68-9f81-e7e41509110f",
    "managed_identity": "fe3fd216-4f83-4fc1-8984-2bbec80a3418",
    "private_endpoint": "db630ad5-52e9-4f4d-9c44-53912fe40053",
    "private_endpoint_audit": "d6759c02-b87f-42b7-892e-71b3f471d782",
    "diagnostics": "55d1f543-d1b0-4811-9663-d6d0dbc6326d",
    "diagnostics_audit": "1b4d1c4e-934c-4703-944c-27c82c06bebb",
    "search_public_disable": "ee980b6d-0eca-4501-8d54-f6290fd512c3",
    "search_public_modify": "9cee519f-d9c1-4fd9-9f79-24ec3449ed30",
    "search_local_auth": "6300012e-e9a4-4649-b41f-a85f5c43be91",
    "search_local_auth_modify": "4eb216f2-9dba-4979-86e6-5d7e63ce3b75",
    "search_private_link_sku": "a049bf77-880b-470f-ba6d-9f21c530cf83",
    "search_private_endpoint": "b698b005-b660-4837-b833-a7aaab26ddba",
    "search_diagnostics": "b4330a05-a843-4bc8-bf9a-cacce50c67f4",
    "ml_public_disable": "438c38d2-3772-465a-a9cc-7a6666a275ce",
    "ml_public_modify": "a10ee784-7409-4941-b091-663697637c0f",
}

BUILTIN_CATALOG = {
    POLICY_IDS["network_restrict"]: ("network-restrict", {"3.0.0", "3.1.0", "3.2.0", "3.3.0"}),
    POLICY_IDS["public_disable_modify"]: ("public-disable-modify", {"3.0.0"}),
    POLICY_IDS["public_disable_legacy"]: ("public-disable-legacy", {"3.0.1", "3.1.0"}),
    POLICY_IDS["local_auth"]: ("local-auth", {"1.0.0", "1.1.0"}),
    POLICY_IDS["model_eligibility"]: ("model-eligibility", {"1.0.0-PREVIEW", "1.0.0", "1.0.1"}),
    POLICY_IDS["approved_models"]: ("approved-models", {"1.0.1", "1.0.2"}),
    POLICY_IDS["managed_identity"]: ("managed-identity", {"1.0.0"}),
    POLICY_IDS["private_endpoint"]: ("private-endpoint", {"3.0.0"}),
    POLICY_IDS["private_endpoint_audit"]: ("private-endpoint", {"1.0.0"}),
    POLICY_IDS["diagnostics"]: ("diagnostics", {"1.0.0", "1.1.0"}),
    POLICY_IDS["diagnostics_audit"]: ("diagnostics", {"1.0.0"}),
    POLICY_IDS["search_public_disable"]: ("public-disable-builtin", {"1.0.1"}),
    POLICY_IDS["search_public_modify"]: ("public-disable-modify", {"1.0.1"}),
    POLICY_IDS["search_local_auth"]: ("local-auth", {"1.0.1"}),
    POLICY_IDS["search_local_auth_modify"]: ("local-auth", {"2.0.0"}),
    POLICY_IDS["search_private_link_sku"]: ("private-link-sku", {"1.0.1"}),
    POLICY_IDS["search_private_endpoint"]: ("private-endpoint", {"1.0.1"}),
    POLICY_IDS["search_diagnostics"]: ("diagnostics", {"5.0.0"}),
    POLICY_IDS["ml_public_disable"]: ("public-disable-builtin", {"2.0.1"}),
    POLICY_IDS["ml_public_modify"]: ("public-disable-modify", {"1.0.3"}),
}

REFERENCES = {
    "policy_catalog": "https://learn.microsoft.com/azure/ai-services/policy-reference",
    "model_policy": "https://learn.microsoft.com/azure/foundry/how-to/model-deployment-policy",
    "assignment": "https://learn.microsoft.com/azure/governance/policy/concepts/assignment-structure",
    "exemption": "https://learn.microsoft.com/azure/governance/policy/concepts/exemption-structure",
    "policy_states": "https://learn.microsoft.com/azure/governance/policy/samples/resource-graph-samples",
    "search_policy": "https://learn.microsoft.com/azure/search/policy-reference",
    "ml_policy": "https://learn.microsoft.com/azure/machine-learning/policy-reference",
}


def build_policy_decisions(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    traces = _policy_traces(snapshot)
    decisions: list[dict[str, Any]] = []
    for subscription in snapshot.get("subscriptions", []) or []:
        subscription_id = str(subscription.get("subscriptionId"))
        name = subscription.get("displayName")
        scoped_traces = [
            trace
            for trace in traces
            if subscription_id in trace["observed_subscription_ids"]
        ]
        resources = [
            resource
            for resource in snapshot.get("resources", []) or []
            if str(resource.get("subscriptionId")) == subscription_id
        ]
        states = [
            state
            for state in snapshot.get("policy", {}).get("states", []) or []
            if str(state.get("subscriptionId")) == subscription_id
        ]
        for kind, label in (
            ("AIServices", "Microsoft Foundry / AIServices"),
            ("OpenAI", "Azure OpenAI"),
        ):
            decisions.append(
                _network_decision(
                    subscription_id,
                    name,
                    kind,
                    label,
                    "unrestricted-public",
                    scoped_traces,
                    resources,
                    states,
                    snapshot,
                )
            )
            decisions.append(
                _network_decision(
                    subscription_id,
                    name,
                    kind,
                    label,
                    "any-public",
                    scoped_traces,
                    resources,
                    states,
                    snapshot,
                )
            )
        decisions.extend(
            _network_decision(
                subscription_id,
                name,
                "MachineLearning",
                "Azure Machine Learning workspace",
                posture,
                scoped_traces,
                resources,
                states,
                snapshot,
            )
            for posture in ("unrestricted-public", "any-public")
        )
        decisions.extend(
            _network_decision(
                subscription_id,
                name,
                "Search",
                "Azure AI Search",
                posture,
                scoped_traces,
                resources,
                states,
                snapshot,
            )
            for posture in ("unrestricted-public", "any-public")
        )
        decisions.extend(
            _supporting_decisions(
                subscription_id,
                name,
                scoped_traces,
                resources,
                states,
                snapshot,
            )
        )
    return decisions


def _policy_traces(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    policy = snapshot.get("policy", {}) or {}
    definitions = policy.get("definitions", {}) or {}
    exemptions = policy.get("exemptions", []) or []
    generated_at = _parse_datetime(snapshot.get("metadata", {}).get("generated_at"))
    traces: list[dict[str, Any]] = []
    for assignment in policy.get("assignments", []) or []:
        assignment_properties = assignment.get("properties", {}) or {}
        assignment_id = str(assignment.get("id", ""))
        definition_id = str(assignment_properties.get("policyDefinitionId", "")).lower()
        definition = definitions.get(definition_id)
        observed_subscription_ids = sorted(
            {
                subscription_id
                for scope in assignment.get("observedAtScopes", []) or []
                if (subscription_id := _subscription_id(str(scope)))
            }
        )
        if definition is None:
            traces.append(
                _base_trace(
                    assignment,
                    definition_id,
                    None,
                    None,
                    observed_subscription_ids,
                    "unreadable",
                    {},
                    [],
                    ["Assigned definition was not readable."],
                    "unreadable",
                )
            )
            continue
        if str(definition.get("type", "")).lower().endswith("/policysetdefinitions"):
            members = definition.get("properties", {}).get("policyDefinitions", []) or []
            for member in members:
                member_definition_id = str(member.get("policyDefinitionId", "")).lower()
                member_definition = definitions.get(member_definition_id)
                reference_id = member.get("policyDefinitionReferenceId")
                if member_definition is None:
                    traces.append(
                        _base_trace(
                            assignment,
                            member_definition_id,
                            definition_id,
                            reference_id,
                            observed_subscription_ids,
                            "unreadable",
                            {},
                            _matching_exemptions(
                                exemptions,
                                assignment_id,
                                reference_id,
                                generated_at,
                            ),
                            ["Initiative member definition was not readable."],
                            "unreadable",
                        )
                    )
                    continue
                parameters = _effective_parameters(
                    member_definition,
                    assignment_properties.get("parameters", {}) or {},
                    member.get("parameters", {}) or {},
                    definition,
                )
                effect, effect_metadata = _effective_effect(
                    member_definition,
                    parameters,
                    assignment_properties.get("overrides", []) or [],
                    reference_id,
                    version_definition=definition,
                )
                traces.append(
                    _trace(
                        assignment,
                        member_definition,
                        definition_id,
                        reference_id,
                        observed_subscription_ids,
                        effect,
                        parameters,
                        _matching_exemptions(
                            exemptions,
                            assignment_id,
                            reference_id,
                            generated_at,
                        ),
                        initiative_definition=definition,
                        member_definition_version=member.get("definitionVersion"),
                        effect_metadata=effect_metadata,
                    )
                )
        else:
            parameters = _effective_parameters(
                definition,
                assignment_properties.get("parameters", {}) or {},
                {},
                None,
            )
            effect, effect_metadata = _effective_effect(
                definition,
                parameters,
                assignment_properties.get("overrides", []) or [],
                None,
            )
            traces.append(
                _trace(
                    assignment,
                    definition,
                    None,
                    None,
                    observed_subscription_ids,
                    effect,
                    parameters,
                    _matching_exemptions(
                        exemptions,
                        assignment_id,
                        None,
                        generated_at,
                    ),
                    effect_metadata=effect_metadata,
                )
            )
    return traces


def _trace(
    assignment: dict[str, Any],
    definition: dict[str, Any],
    initiative_id: str | None,
    reference_id: str | None,
    observed_subscription_ids: list[str],
    effect: str,
    parameters: dict[str, Any],
    exemptions: list[dict[str, Any]],
    *,
    initiative_definition: dict[str, Any] | None = None,
    member_definition_version: Any = None,
    effect_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    definition_id = str(definition.get("id", "")).lower()
    definition_guid = definition_id.rstrip("/").rsplit("/", 1)[-1]
    semantics, limitations, target_kinds = _definition_semantics(
        definition,
        definition_guid,
    )
    trace = _base_trace(
        assignment,
        definition_id,
        initiative_id,
        reference_id,
        observed_subscription_ids,
        effect,
        parameters,
        exemptions,
        limitations,
        semantics,
        definition,
    )
    trace["target_kinds"] = target_kinds
    trace.update(effect_metadata or {})
    predicates = _conjunctive_predicates(
        definition.get("properties", {}).get("policyRule", {}).get("if")
    )
    trace["condition_fields"] = (
        sorted({field for field, _, _ in predicates}) if predicates else []
    )
    trace["target_resource_types"] = _target_resource_types(predicates or [])
    version_consistent, version_limit = _assignment_version_consistency(
        assignment,
        initiative_definition or definition,
    )
    member_version_consistent, member_version_limit = (
        _member_version_consistency(
            member_definition_version,
            definition,
        )
    )
    version_consistent = version_consistent and member_version_consistent
    version_consistent = (
        version_consistent
        and (effect_metadata or {}).get(
            "override_definition_version_consistent",
            True,
        )
    )
    trace["definition_version_consistent"] = version_consistent
    if version_limit:
        trace["limitations"].append(version_limit)
    if member_version_limit:
        trace["limitations"].append(member_version_limit)
    trace["limitations"].extend(
        (effect_metadata or {}).get(
            "override_limitations",
            [],
        )
    )
    trace["member_definition_version"] = member_definition_version
    trace["initiative_definition_version"] = (
        (initiative_definition or {}).get("properties", {}).get("version")
        or (initiative_definition or {})
        .get("properties", {})
        .get("metadata", {})
        .get("version")
    )
    unresolved = set(
        parameters.get("__unresolved_parameters", [])
        or []
    )
    if trace.get(
        "effect_parameter_overridden_globally"
    ):
        unresolved.discard(
            trace.get("effect_parameter_name")
        )
    if unresolved:
        trace["limitations"].append(
            "Unresolved initiative/member parameter expressions: "
            + ", ".join(
                str(item)
                for item in sorted(
                    unresolved,
                    key=str,
                )
            )
        )
    return trace


def _base_trace(
    assignment: dict[str, Any],
    definition_id: str,
    initiative_id: str | None,
    reference_id: str | None,
    observed_subscription_ids: list[str],
    effect: str,
    parameters: dict[str, Any],
    exemptions: list[dict[str, Any]],
    limitations: list[str],
    semantics: str = "unsupported",
    definition: dict[str, Any] | None = None,
) -> dict[str, Any]:
    properties = assignment.get("properties", {}) or {}
    return {
        "assignment_id": assignment.get("id"),
        "assignment_name": assignment.get("name"),
        "assignment_display_name": properties.get("displayName"),
        "assignment_scope": properties.get("scope") or _parent_scope(str(assignment.get("id", ""))),
        "observed_at_scopes": assignment.get("observedAtScopes", []) or [],
        "observed_subscription_ids": observed_subscription_ids,
        "definition_id": definition_id,
        "definition_display_name": (definition or {}).get("properties", {}).get("displayName"),
        "initiative_id": initiative_id,
        "policy_definition_reference_id": reference_id,
        "semantics": semantics,
        "effect": effect,
        "parameters": parameters,
        "enforcement_mode": properties.get("enforcementMode", "Default"),
        "not_scopes": properties.get("notScopes", []) or [],
        "resource_selectors": properties.get("resourceSelectors", []) or [],
        "overrides": properties.get("overrides", []) or [],
        "assignment_definition_version": properties.get("definitionVersion"),
        "assignment_effective_definition_version": properties.get(
            "effectiveDefinitionVersion"
        ),
        "definition_version": (definition or {}).get("properties", {}).get(
            "version"
        )
        or (definition or {}).get("properties", {}).get("metadata", {}).get(
            "version"
        ),
        "exemptions": exemptions,
        "limitations": limitations,
    }


def _definition_semantics(
    definition: dict[str, Any],
    definition_guid: str,
) -> tuple[str, list[str], list[str]]:
    canonical_id = (
        f"/providers/microsoft.authorization/policydefinitions/{definition_guid}"
    )
    properties = definition.get("properties", {}) or {}
    if (
        definition_guid in BUILTIN_CATALOG
        and str(definition.get("id", "")).lower() == canonical_id
        and str(properties.get("policyType", "")).lower() == "builtin"
    ):
        semantics, versions = BUILTIN_CATALOG[definition_guid]
        version = str(properties.get("version") or properties.get("metadata", {}).get("version") or "")
        if version not in versions:
            return (
                "unsupported",
                [f"Built-in policy version {version or 'unresolved'} isn't in the supported catalog."],
                [],
            )
        limitations = (
            ["Definition is deprecated; detect active use but prefer current controls."]
            if definition_guid == POLICY_IDS["public_disable_legacy"]
            else []
        )
        return semantics, limitations, []
    predicates = _conjunctive_predicates(
        properties.get("policyRule", {}).get("if")
    )
    if predicates is None:
        return (
            "unsupported",
            ["Custom condition uses unsupported or non-conjunctive expressions."],
            [],
        )
    target_resource_types = _target_resource_types(predicates)
    type_predicates = [
        item for item in predicates if item[0].lower() == "type"
    ]
    type_match = len(type_predicates) == 1 and len(target_resource_types) == 1
    ai_type_match = type_match and target_resource_types[0].lower() in {
        "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices",
        "microsoft.machinelearningservices/workspaces",
    }
    public_not_disabled = _predicate_public_enabled(
        predicates,
    )
    default_not_deny = _predicate_not_equals_suffix(
        predicates,
        "networkAcls.defaultAction",
        "Deny",
    )
    target_kinds = _target_kinds(predicates)
    recognized_fields = {
        "type",
        "kind",
        "microsoft.cognitiveservices/accounts/publicnetworkaccess",
        "microsoft.cognitiveservices/accounts/networkacls.defaultaction",
        "microsoft.search/searchservices/publicnetworkaccess",
        "microsoft.machinelearningservices/workspaces/publicnetworkaccess",
    }
    extra_fields = [
        field for field, _, _ in predicates if field.lower() not in recognized_fields
    ]
    invalid_known_predicates = [
        (field, operator, value)
        for field, operator, value in predicates
        if not _supported_custom_predicate(field, operator, value)
    ]
    repeated_fields = {
        field.lower()
        for field, _, _ in predicates
        if sum(
            1
            for candidate, _, _ in predicates
            if candidate.lower() == field.lower()
        )
        > 1
    }
    if extra_fields or invalid_known_predicates or repeated_fields:
        return (
            "supporting-custom" if ai_type_match else "unsupported",
            [
                "Custom condition is retained as supporting evidence but not used as universal Deny proof: "
                + ", ".join(
                    part
                    for part in (
                        (
                            "additional fields "
                            + ", ".join(sorted(set(extra_fields)))
                            if extra_fields
                            else ""
                        ),
                        (
                            "unsupported operators/values"
                            if invalid_known_predicates
                            else ""
                        ),
                        (
                            "repeated fields "
                            + ", ".join(sorted(repeated_fields))
                            if repeated_fields
                            else ""
                        ),
                    )
                    if part
                )
            ],
            target_kinds,
        )
    cognitive_type = (
        ai_type_match
        and target_resource_types[0].lower()
        == "microsoft.cognitiveservices/accounts"
    )
    if cognitive_type and public_not_disabled and default_not_deny:
        return (
            "network-restrict",
            ["Custom exact conjunctive semantic match."],
            target_kinds,
        )
    if ai_type_match and public_not_disabled:
        return (
            "public-disable-custom",
            ["Custom exact conjunctive semantic match."],
            target_kinds,
        )
    return (
        "supporting-custom",
        ["Custom rule is reported as supporting evidence only."],
        target_kinds,
    )


def _conjunctive_predicates(node: Any) -> list[tuple[str, str, Any]] | None:
    if not isinstance(node, dict):
        return None
    if "allOf" in node:
        result: list[tuple[str, str, Any]] = []
        for child in node.get("allOf", []):
            child_result = _conjunctive_predicates(child)
            if child_result is None:
                return None
            result.extend(child_result)
        return result
    if "anyOf" in node or "count" in node or "value" in node:
        return None
    field = node.get("field")
    if not field:
        return None
    for operator in ("equals", "notEquals", "in", "notIn", "exists"):
        if operator in node:
            return [(str(field), operator, node[operator])]
    return None


def _predicate_equals(
    predicates: list[tuple[str, str, Any]],
    field: str,
    value: str,
) -> bool:
    return any(
        predicate_field.lower() == field.lower()
        and operator == "equals"
        and str(predicate_value).lower() == value.lower()
        for predicate_field, operator, predicate_value in predicates
    )


def _predicate_not_equals_suffix(
    predicates: list[tuple[str, str, Any]],
    suffix: str,
    value: str,
) -> bool:
    return any(
        predicate_field.lower().endswith(suffix.lower())
        and operator == "notEquals"
        and str(predicate_value).lower() == value.lower()
        for predicate_field, operator, predicate_value in predicates
    )


def _predicate_public_enabled(
    predicates: list[tuple[str, str, Any]],
) -> bool:
    return any(
        field.lower().endswith("publicnetworkaccess")
        and (
            (operator == "notEquals" and str(value).lower() == "disabled")
            or (operator == "equals" and str(value).lower() == "enabled")
        )
        for field, operator, value in predicates
    )


def _supported_custom_predicate(
    field: str,
    operator: str,
    value: Any,
) -> bool:
    lowered = field.lower()
    if lowered == "type":
        return operator == "equals" and str(value).lower() in {
            "microsoft.cognitiveservices/accounts",
            "microsoft.search/searchservices",
            "microsoft.machinelearningservices/workspaces",
        }
    if lowered == "kind":
        return operator == "equals" and bool(str(value).strip())
    if lowered.endswith("publicnetworkaccess"):
        return (
            operator == "equals" and str(value).lower() == "enabled"
        ) or (
            operator == "notEquals" and str(value).lower() == "disabled"
        )
    if lowered.endswith("networkacls.defaultaction"):
        return operator == "notEquals" and str(value).lower() == "deny"
    return False


def _target_resource_types(
    predicates: list[tuple[str, str, Any]],
) -> list[str]:
    return sorted(
        {
            str(value)
            for field, operator, value in predicates
            if field.lower() == "type" and operator == "equals"
        }
    )


def _target_kinds(
    predicates: list[tuple[str, str, Any]],
) -> list[str]:
    kinds: set[str] = set()
    for field, operator, value in predicates:
        if field.lower() != "kind":
            continue
        if operator == "equals":
            kinds.add(str(value))
    return sorted(kinds)


def _assignment_version_consistency(
    assignment: dict[str, Any],
    definition: dict[str, Any],
) -> tuple[bool, str | None]:
    assignment_properties = assignment.get("properties", {}) or {}
    definition_properties = definition.get("properties", {}) or {}
    observed_version = str(
        definition_properties.get("version")
        or definition_properties.get("metadata", {}).get("version")
        or ""
    )
    pins = [
        str(value)
        for value in (
            assignment_properties.get("definitionVersion"),
            assignment_properties.get("effectiveDefinitionVersion"),
        )
        if value not in (None, "")
    ]
    if not pins:
        return True, None
    if not observed_version:
        return (
            False,
            "Assignment pins a policy definition version, but the readable definition version is unresolved.",
        )
    conflicting = [
        pin for pin in pins if not _version_pattern_matches(pin, observed_version)
    ]
    if conflicting:
        return (
            False,
            "Assignment definition version "
            + ", ".join(conflicting)
            + f" conflicts with readable definition version {observed_version}.",
        )
    return True, None


def _version_pattern_matches(pattern: str, version: str) -> bool:
    pattern_parts = pattern.lower().split(".")
    version_parts = version.lower().split(".")
    if len(pattern_parts) != len(version_parts):
        return pattern.lower() == version.lower()
    return all(
        expected in {"*", actual} for expected, actual in zip(pattern_parts, version_parts)
    )


def _member_version_consistency(
    member_version: Any,
    definition: dict[str, Any],
) -> tuple[bool, str | None]:
    if member_version in (None, ""):
        return True, None
    observed_version = str(
        definition.get("properties", {}).get("version")
        or definition.get("properties", {}).get("metadata", {}).get("version")
        or ""
    )
    if not observed_version:
        return (
            False,
            "Initiative member pins a definition version, but the readable member version is unresolved.",
        )
    if not _version_pattern_matches(str(member_version), observed_version):
        return (
            False,
            f"Initiative member definition version {member_version} conflicts with readable member version {observed_version}.",
        )
    return True, None


def _effective_parameters(
    definition: dict[str, Any],
    assignment_parameters: dict[str, Any],
    member_parameters: dict[str, Any],
    initiative: dict[str, Any] | None,
) -> dict[str, Any]:
    values = {
        name: parameter.get("defaultValue")
        for name, parameter in definition.get("properties", {}).get("parameters", {}).items()
        if "defaultValue" in parameter
    }
    initiative_parameters = (initiative or {}).get("properties", {}).get("parameters", {}) or {}
    unresolved: list[str] = []
    if initiative is not None:
        for name, value in member_parameters.items():
            raw = value.get("value") if isinstance(value, dict) else value
            parameter_name = _parameter_expression(raw)
            if parameter_name:
                assignment_value = assignment_parameters.get(parameter_name, {})
                if isinstance(assignment_value, dict) and "value" in assignment_value:
                    values[name] = assignment_value["value"]
                elif "defaultValue" in initiative_parameters.get(parameter_name, {}):
                    values[name] = initiative_parameters[parameter_name]["defaultValue"]
                else:
                    unresolved.append(name)
                    values.pop(name, None)
            else:
                values[name] = raw
    else:
        for name, value in assignment_parameters.items():
            values[name] = value.get("value") if isinstance(value, dict) else value
    if unresolved:
        values["__unresolved_parameters"] = unresolved
    return values


def _effective_effect(
    definition: dict[str, Any],
    parameters: dict[str, Any],
    overrides: list[dict[str, Any]],
    reference_id: str | None,
    *,
    version_definition: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    raw_effect = (
        definition.get("properties", {})
        .get("policyRule", {})
        .get("then", {})
        .get("effect")
    )
    parameter_name = _parameter_expression(raw_effect)
    if parameter_name:
        effect = (
            parameters.get(parameter_name)
            if parameter_name not in parameters.get("__unresolved_parameters", [])
            else "unresolved"
        )
    elif isinstance(raw_effect, str) and raw_effect.strip().startswith("["):
        effect = "unresolved"
    else:
        effect = raw_effect
    global_effect = str(effect or "unresolved")
    scoped_effects: list[str] = []
    scoped_version_overrides: list[str] = []
    effect_override_state = "NONE"
    effect_parameter_overridden_globally = False
    definition_version_override_state = "NONE"
    override_definition_version_consistent = True
    general_override_limitations: list[str] = []
    version_override_limitations: list[str] = []
    override_evidence: list[dict[str, Any]] = []
    version_target = version_definition or definition
    version_properties = (
        version_target.get("properties", {}) or {}
    )
    observed_version = str(
        version_properties.get("version")
        or version_properties
        .get("metadata", {})
        .get("version")
        or ""
    )
    version_target_is_builtin = (
        str(version_properties.get("policyType") or "")
        .lower()
        == "builtin"
    )
    hard_unresolved = False
    version_unresolved = False
    for index, override in enumerate(overrides):
        if not isinstance(override, dict):
            hard_unresolved = True
            general_override_limitations.append(
                f"Override {index} is malformed."
            )
            continue
        kind = str(override.get("kind") or "").lower()
        if kind not in {
            "policyeffect",
            "definitionversion",
        }:
            hard_unresolved = True
            general_override_limitations.append(
                f"Override {index} uses an unsupported kind."
            )
            continue
        selector_state, selector_kinds = (
            _override_selector_state(
                override,
                reference_id,
                kind,
            )
        )
        if selector_state == "UNRELATED":
            continue
        value = override.get("value")
        value_text = str(value or "")
        evidence = {
            "index": index,
            "kind": kind,
            "selector_state": selector_state,
            "selector_kinds": selector_kinds,
            "value": value,
        }
        override_evidence.append(evidence)
        if (
            selector_state == "UNRESOLVED"
            or not value_text
            or value_text.strip().startswith("[")
        ):
            hard_unresolved = True
            general_override_limitations.append(
                f"Override {index} could not be resolved safely."
            )
            continue
        if kind == "policyeffect":
            if selector_state == "GLOBAL":
                global_effect = value_text
                scoped_effects = []
                effect_override_state = "GLOBAL"
                effect_parameter_overridden_globally = bool(
                    parameter_name
                )
            else:
                if value_text.lower() != global_effect.lower():
                    effect_override_state = "SCOPED"
                    scoped_effects.append(value_text)
            continue

        if not version_target_is_builtin:
            hard_unresolved = True
            general_override_limitations.append(
                "definitionVersion overrides are supported only "
                "for built-in definitions or initiatives."
            )
            continue

        version_matches = bool(
            observed_version
            and _version_pattern_matches(
                value_text,
                observed_version,
            )
        )
        if selector_state == "GLOBAL":
            definition_version_override_state = "GLOBAL"
            scoped_version_overrides = []
            version_override_limitations = []
            if not version_matches:
                version_unresolved = True
                override_definition_version_consistent = False
                version_override_limitations.append(
                    "A global definitionVersion override does not match "
                    "the readable definition version."
                )
            else:
                version_unresolved = False
                override_definition_version_consistent = True
        else:
            if not version_matches:
                definition_version_override_state = "SCOPED"
                scoped_version_overrides.append(
                    value_text
                )
                override_definition_version_consistent = False
                version_override_limitations.append(
                    "A resource-location definitionVersion override may "
                    "change policy semantics for only part of the scope."
                )
            else:
                definition_version_override_state = (
                    "SCOPED_MATCHED"
                )

    if (
        hard_unresolved
        or version_unresolved
        or global_effect.lower() == "unresolved"
    ):
        final_effect = "unresolved"
        resolved_state = "UNRESOLVED"
    elif scoped_effects or scoped_version_overrides:
        final_effect = "scoped"
        resolved_state = "SCOPED"
    else:
        final_effect = global_effect
        resolved_state = (
            effect_override_state
            if effect_override_state != "NONE"
            else definition_version_override_state
        )
    return final_effect, {
        "base_effect": str(effect or "unresolved"),
        "effect_resolution_state": resolved_state,
        "effect_override_state": effect_override_state,
        "effect_parameter_name": parameter_name,
        "effect_parameter_overridden_globally": (
            effect_parameter_overridden_globally
        ),
        "definition_version_override_state": (
            definition_version_override_state
        ),
        "effect_variants": sorted(
            {global_effect, *scoped_effects},
            key=str.lower,
        ),
        "scoped_definition_versions": sorted(
            set(scoped_version_overrides),
            key=str.lower,
        ),
        "override_evidence": override_evidence,
        "override_definition_version_consistent": (
            override_definition_version_consistent
        ),
        "override_limitations": [
            *general_override_limitations,
            *version_override_limitations,
        ],
    }


def _override_selector_state(
    override: dict[str, Any],
    reference_id: str | None,
    override_kind: str,
) -> tuple[str, list[str]]:
    selectors = override.get("selectors")
    if selectors in (None, []):
        return "GLOBAL", []
    if not isinstance(selectors, list):
        return "UNRESOLVED", []
    selector_kinds: list[str] = []
    location_scoped = False
    seen_kinds: set[str] = set()
    for selector in selectors:
        if not isinstance(selector, dict):
            return "UNRESOLVED", selector_kinds
        kind = str(selector.get("kind") or "").lower()
        selector_kinds.append(kind)
        if not kind or kind in seen_kinds:
            return "UNRESOLVED", selector_kinds
        seen_kinds.add(kind)
        allowed = selector.get("in")
        denied = selector.get("notIn")
        if (allowed is None) == (denied is None):
            return "UNRESOLVED", selector_kinds
        values = allowed if allowed is not None else denied
        if not isinstance(values, list) or not all(
            isinstance(item, str) and item
            for item in values
        ):
            return "UNRESOLVED", selector_kinds
        if kind == "policydefinitionreferenceid":
            if override_kind != "policyeffect":
                return "UNRESOLVED", selector_kinds
            if reference_id is None:
                return "UNRELATED", selector_kinds
            if allowed is not None and reference_id not in values:
                return "UNRELATED", selector_kinds
            if denied is not None and reference_id in values:
                return "UNRELATED", selector_kinds
        elif kind == "resourcelocation":
            if allowed is not None and not values:
                return "UNRELATED", selector_kinds
            if denied is not None and not values:
                continue
            location_scoped = True
        else:
            return "UNRESOLVED", selector_kinds
    return (
        "SCOPED" if location_scoped else "GLOBAL",
        selector_kinds,
    )


def _matching_exemptions(
    exemptions: list[dict[str, Any]],
    assignment_id: str,
    reference_id: str | None,
    generated_at: datetime | None,
) -> list[dict[str, Any]]:
    result = []
    now = generated_at or datetime.now(timezone.utc)
    for exemption in exemptions:
        properties = exemption.get("properties", {}) or {}
        if str(properties.get("policyAssignmentId", "")).lower() != assignment_id.lower():
            continue
        expires = _parse_datetime(properties.get("expiresOn"))
        reference_ids = {str(item) for item in properties.get("policyDefinitionReferenceIds", []) or []}
        applies_to_member = not reference_ids or str(reference_id) in reference_ids
        result.append(
            {
                "id": exemption.get("id"),
                "scope": _parent_scope(str(exemption.get("id", ""))),
                "category": properties.get("exemptionCategory"),
                "expires_on": properties.get("expiresOn"),
                "expired": bool(expires and expires < now),
                "reference_ids": sorted(reference_ids),
                "applies_to_member": applies_to_member,
                "resource_selectors": properties.get("resourceSelectors", []) or [],
                "observed_at_scopes": exemption.get("observedAtScopes", []) or [],
            }
        )
    return result


def _network_decision(
    subscription_id: str,
    subscription_name: str | None,
    kind: str,
    kind_label: str,
    posture: str,
    traces: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    relevant = [
        trace
        for trace in traces
        if _trace_may_have_semantics(
            trace,
            {
                "network-restrict",
                "public-disable-custom",
                "public-disable-builtin",
                "public-disable-legacy",
                "public-disable-modify",
            },
        )
        and _trace_targets_kind(trace, kind)
    ]
    deny_traces = [
        trace
        for trace in relevant
        if trace["effect"].lower() == "deny"
        and str(trace["enforcement_mode"]).lower() != "donotenforce"
        and (
            posture == "unrestricted-public"
            or trace["semantics"]
            in {
                "public-disable-custom",
                "public-disable-builtin",
                "public-disable-legacy",
            }
        )
    ]
    universal = [trace for trace in deny_traces if _trace_is_universal(trace, subscription_id)]
    targeted = [trace for trace in deny_traces if trace not in universal]
    modify_traces = [
        trace
        for trace in relevant
        if trace["semantics"] == "public-disable-modify"
        and trace["effect"].lower() == "modify"
        and str(trace["enforcement_mode"]).lower() != "donotenforce"
    ]
    nonblocking = [
        trace
        for trace in relevant
        if trace["effect"].lower()
        in {
            "audit",
            "auditifnotexists",
            "modify",
            "deployifnotexists",
            "disabled",
        }
        or str(trace["enforcement_mode"]).lower() == "donotenforce"
    ]
    unresolved_effects = [
        trace
        for trace in relevant
        if trace["effect"].lower() == "unresolved"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
        and _trace_scope_is_universal(
            trace,
            subscription_id,
        )
    ]
    scoped_effects = [
        trace
        for trace in relevant
        if trace["effect"].lower() == "scoped"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
    ]
    configuration_incomplete = _policy_configuration_incomplete(
        snapshot,
        subscription_id,
    )
    trace_incomplete = any(
        (
            trace.get("effect") == "unreadable"
            or trace.get("semantics") == "unreadable"
        )
        and _trace_is_universal(
            trace,
            subscription_id,
        )
        for trace in relevant
    )
    exemptions_incomplete = _policy_exemptions_incomplete(
        snapshot,
        subscription_id,
    )
    states_incomplete = _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy states"},
    )
    if universal and exemptions_incomplete:
        state = "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A readable Deny assignment is configured, but exemption evidence is incomplete. "
            "A hidden applicable exemption could change the effective outcome."
        )
    elif universal and modify_traces:
        state = "DENY_AND_MODIFY_CONFIGURED"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "Deny and an overlapping Modify assignment target public network access. Azure Policy "
            "effect ordering can apply Modify before Deny, so configuration does not prove every "
            "request would be blocked rather than modified."
        )
    elif universal:
        state = "CONFIGURED_UNIVERSAL_DENY"
        would_deny: bool | None = True
        status = "PASS"
        severity = "INFO"
        conclusion = (
            f"Readable assignment configuration supports a universal Deny for new {kind_label} "
            f"resources with {posture.replace('-', ' ')}. This is not a live deployment test."
        )
    elif targeted:
        state = "CONFIGURED_TARGETED_DENY"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "At least one Deny is configured, but exclusions, selectors, scoped exemptions, "
            "or other conditions prevent a universal conclusion."
        )
    elif trace_incomplete:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A relevant assignment was retained, but its definition "
            "or initiative member was unreadable."
        )
    elif unresolved_effects:
        state = "UNKNOWN_EFFECT_OVERRIDE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A relevant assignment has an unresolved effect or "
            "definition-version override and cannot prove Deny or "
            "a known non-blocking outcome."
        )
    elif configuration_incomplete:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        would_deny = None
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = "Policy evidence is incomplete; absence of a retained Deny is not proof of allowance."
    elif scoped_effects:
        state = "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A location- or version-scoped override changes the "
            "effective result for only part of the assignment scope."
        )
    elif nonblocking:
        state = "NON_BLOCKING_CONTROL_ONLY"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "Relevant policy configuration is readable, but the effective behavior is non-blocking "
            "for this create-time scenario."
        )
    else:
        state = "NO_DENY_EVIDENCE"
        would_deny = None
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "No readable assignment proves a create-time Deny for this scenario. This does not "
            "prove that creation is allowed or that no other Azure control exists."
        )
    current = _current_network_posture(resources, kind)
    existing_states = _policy_states_for_traces(states, relevant)
    if universal and current["unrestricted_public"] > 0:
        conclusion += (
            " Existing unrestricted public resources are observed despite Deny configuration; "
            "review assignment timing/scope, exemptions, and PolicyResources state separately."
        )
    title_posture = (
        "unrestricted public access"
        if posture == "unrestricted-public"
        else "any public access, including selected networks"
    )
    return {
        "decision_id": _decision_id(subscription_id, kind, posture),
        "subscription_id": subscription_id,
        "subscription_name": subscription_name,
        "scenario": f"{kind.lower()}-{posture}",
        "title": f"Would policy deny new {kind_label} with {title_posture}?",
        "category": "network",
        "target_kind": kind,
        "target_posture": posture,
        "decision_state": state,
        "would_deny": would_deny,
        "status": status,
        "severity": severity,
        "conclusion": conclusion,
        "current_posture": current,
        "traces": relevant,
        "policy_state_evidence": existing_states,
        "policy_state_complete": not states_incomplete,
        "limits": [
            "Configured Deny is inferred from readable assignment semantics; no deployment was attempted.",
            "PolicyResources describes existing evaluation state, not create-time proof.",
            "Network-restrict policy 037eea7a allows publicNetworkAccess Enabled when defaultAction is Deny.",
            *(
                [
                    "PolicyResources state collection is incomplete; current compliance state remains unverified."
                ]
                if states_incomplete
                else []
            ),
        ],
        "action": (
            "Review each trace, exclusions, selectors, exemptions, and current resource posture. "
            "Use Azure Policy Compliance and Activity Log to verify observed behavior."
        ),
        "verify": (
            "Azure portal > Policy > Assignments/Compliance at the named scope; compare the exact "
            "assignment, initiative member reference, effective effect, parameters, and exemptions."
        ),
        "references": [
            (
                REFERENCES["search_policy"]
                if kind.lower() == "search"
                else REFERENCES["ml_policy"]
                if kind.lower() == "machinelearning"
                else REFERENCES["policy_catalog"]
            ),
            REFERENCES["assignment"],
            REFERENCES["exemption"],
        ],
    }


def _supporting_decisions(
    subscription_id: str,
    subscription_name: str | None,
    traces: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> list[dict[str, Any]]:
    decisions = []
    for semantics, title, category in (
        ("local-auth", "Would policy deny AI/Search key authentication?", "authentication"),
        ("managed-identity", "Would policy deny Cognitive Services accounts without managed identity?", "identity"),
        ("private-endpoint", "Is a private-endpoint deployment policy configured?", "private-link"),
        ("private-link-sku", "Does Search policy require a private-link-capable SKU?", "private-link"),
        ("diagnostics", "Is a diagnostics deployment/audit policy configured?", "diagnostics"),
    ):
        relevant = [
            trace
            for trace in traces
            if _trace_may_have_semantics(
                trace,
                {semantics},
            )
        ]
        decisions.append(
            _supporting_decision(
                subscription_id,
                subscription_name,
                semantics,
                title,
                category,
                relevant,
                states,
                snapshot,
            )
        )
    decisions.append(
        _model_decision(
            subscription_id,
            subscription_name,
            "model-eligibility",
            "Would policy restrict preview or non-direct Foundry models?",
            [
                trace
                for trace in traces
                if _trace_may_have_semantics(
                    trace,
                    {"model-eligibility"},
                )
            ],
            states,
            snapshot,
        )
    )
    decisions.append(
        _model_decision(
            subscription_id,
            subscription_name,
            "approved-models",
            "Would policy restrict Foundry deployments to approved models or publishers?",
            [
                trace
                for trace in traces
                if _trace_may_have_semantics(
                    trace,
                    {"approved-models"},
                )
            ],
            states,
            snapshot,
        )
    )
    custom_supporting = [
        trace
        for trace in traces
        if trace["semantics"] == "supporting-custom"
        and _definition_targets_other_ai(trace)
    ]
    if custom_supporting:
        decisions.append(
            {
                "decision_id": _decision_id(subscription_id, "supporting", "other-ai"),
                "subscription_id": subscription_id,
                "subscription_name": subscription_name,
                "scenario": "other-ai-supporting-guardrails",
                "title": "Other readable Search, ML, region, or SKU guardrails",
                "category": "supporting",
                "decision_state": "SUPPORTING_EVIDENCE",
                "would_deny": None,
                "status": "REVIEW",
                "severity": "LOW",
                "conclusion": (
                    "Additional AI-related assignments are visible, but AIxSec does not infer a "
                    "customer allowlist or universal requirement from optional controls."
                ),
                "current_posture": {},
                "traces": custom_supporting,
                "policy_state_evidence": _policy_states_for_traces(states, custom_supporting),
                "limits": ["Custom rule semantics are not used as primary Deny proof."],
                "action": "Review the exact rule, baseline, and affected scopes.",
                "verify": "Azure portal > Policy > Definitions and Assignments.",
                "references": [REFERENCES["policy_catalog"]],
            }
        )
    return decisions


def _supporting_decision(
    subscription_id: str,
    subscription_name: str | None,
    semantics: str,
    title: str,
    category: str,
    traces: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    active = [
        trace
        for trace in traces
        if str(trace["enforcement_mode"]).lower() != "donotenforce"
        and trace["effect"].lower() != "disabled"
    ]
    inactive = [trace for trace in traces if trace not in active]
    unreadable = [
        trace
        for trace in traces
        if trace.get("effect") == "unreadable"
        or trace.get("semantics") == "unreadable"
    ]
    unreadable_universal = [
        trace
        for trace in unreadable
        if _trace_is_universal(
            trace,
            subscription_id,
        )
    ]
    effective = [
        trace for trace in active if _trace_is_universal(trace, subscription_id)
    ]
    targeted = [trace for trace in active if trace not in effective]
    denies = [trace for trace in effective if trace["effect"].lower() == "deny"]
    nonblocking = [
        trace
        for trace in effective
        if trace["effect"].lower()
        in {"audit", "auditifnotexists", "modify", "deployifnotexists"}
    ]
    unresolved_effects = [
        trace
        for trace in active
        if trace["effect"].lower() == "unresolved"
        and _trace_scope_is_universal(
            trace,
            subscription_id,
        )
    ]
    scoped_effects = [
        trace
        for trace in active
        if trace["effect"].lower() == "scoped"
    ]
    exemptions_incomplete = _policy_exemptions_incomplete(
        snapshot,
        subscription_id,
    )
    states_incomplete = _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy states"},
    )
    if denies and exemptions_incomplete:
        state = "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = (
            "A readable Deny assignment is configured, but exemption evidence is incomplete."
        )
    elif denies:
        state = "CONFIGURED_DENY"
        status = "PASS"
        severity = "INFO"
        conclusion = "Readable effective Deny assignment is configured."
    elif unresolved_effects:
        state = "UNKNOWN_EFFECT_OVERRIDE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = (
            "A relevant supporting assignment has an unresolved "
            "effect or definition-version override."
        )
    elif scoped_effects:
        state = "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A location- or version-scoped override changes the "
            "supporting effect for only part of the assignment scope."
        )
    elif nonblocking:
        state = "CONFIGURED_NON_BLOCKING"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "A supporting Audit/Modify/DeployIfNotExists control is configured; it is not "
            "create-time Deny evidence."
        )
    elif targeted:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A supporting assignment is configured, but scope, selectors, exclusions, exemptions, "
            "or unsupported conditions prevent a subscription-wide conclusion."
        )
    elif inactive:
        state = "CONFIGURED_NOT_ENFORCED"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "Relevant assignment configuration is visible, but it is Disabled or uses "
            "DoNotEnforce and therefore is not enforcement evidence."
        )
    elif unreadable_universal:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = (
            "A relevant assignment was retained, but its definition "
            "or initiative member was unreadable."
        )
    elif unreadable:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "An unreadable assignment exists only at a narrower scope "
            "and cannot establish a subscription-wide supporting control."
        )
    elif _policy_configuration_incomplete(snapshot, subscription_id):
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "MEDIUM"
        conclusion = "Policy evidence is incomplete."
    else:
        state = "NO_EVIDENCE_OPTIONAL_CONTROL"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "No readable assignment was found. AIxSec does not treat this optional supporting "
            "control as universal noncompliance."
        )
    return {
        "decision_id": _decision_id(subscription_id, semantics, "supporting"),
        "subscription_id": subscription_id,
        "subscription_name": subscription_name,
        "scenario": semantics,
        "title": title,
        "category": category,
        "decision_state": state,
        "would_deny": (
            True if denies and not exemptions_incomplete else None
        ),
        "status": status,
        "severity": severity,
        "conclusion": conclusion,
        "current_posture": {},
        "traces": traces,
        "policy_state_evidence": _policy_states_for_traces(states, traces),
        "policy_state_complete": not states_incomplete,
        "limits": [
            "Supporting controls are separate from public-access Deny scenarios.",
            *(
                [
                    "PolicyResources state collection is incomplete; current compliance state remains unverified."
                ]
                if states_incomplete
                else []
            ),
        ],
        "action": "Review organization requirements and exact assignment semantics.",
        "verify": "Azure portal > Policy > Assignments/Compliance at the named scope.",
        "references": [REFERENCES["policy_catalog"]],
    }


def _model_decision(
    subscription_id: str,
    subscription_name: str | None,
    semantics: str,
    title: str,
    traces: list[dict[str, Any]],
    states: list[dict[str, Any]],
    snapshot: dict[str, Any],
) -> dict[str, Any]:
    active_denies = [
        trace
        for trace in traces
        if trace["effect"].lower() == "deny"
        and str(trace["enforcement_mode"]).lower() != "donotenforce"
    ]
    inactive = [
        trace
        for trace in traces
        if str(trace["enforcement_mode"]).lower() == "donotenforce"
        or trace["effect"].lower() == "disabled"
    ]
    unreadable = [
        trace
        for trace in traces
        if trace.get("effect") == "unreadable"
        or trace.get("semantics") == "unreadable"
    ]
    unreadable_universal = [
        trace
        for trace in unreadable
        if _trace_is_universal(
            trace,
            subscription_id,
        )
    ]
    unresolved_effects = [
        trace
        for trace in traces
        if trace["effect"].lower() == "unresolved"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
        and _trace_scope_is_universal(
            trace,
            subscription_id,
        )
    ]
    scoped_effects = [
        trace
        for trace in traces
        if trace["effect"].lower() == "scoped"
        and str(trace["enforcement_mode"]).lower()
        != "donotenforce"
    ]
    effective = [
        trace
        for trace in active_denies
        if _trace_is_universal(trace, subscription_id)
    ]
    targeted_denies = [trace for trace in active_denies if trace not in effective]
    restrictive = []
    nonrestrictive = []
    uncertain = []
    for trace in effective:
        if semantics == "model-eligibility":
            direct_only = _policy_bool(
                trace["parameters"].get("onlyAllowDirectFromAzure")
            )
            deny_preview = _policy_bool(
                trace["parameters"].get("denyPreviewModels")
            )
            if direct_only is None or deny_preview is None:
                uncertain.append(trace)
            elif direct_only or deny_preview:
                restrictive.append(trace)
            else:
                nonrestrictive.append(trace)
        else:
            publishers = trace["parameters"].get("allowedPublishers")
            assets = trace["parameters"].get("allowedAssetIds")
            if not isinstance(publishers, list) or not isinstance(assets, list):
                uncertain.append(trace)
                continue
            restrictive.append(trace)
            trace["restriction_summary"] = (
                "Deny all models because both allowlists are empty."
                if not publishers and not assets
                else f"{len(publishers)} publisher(s), {len(assets)} asset prefix(es)."
            )
    exemptions_incomplete = _policy_exemptions_incomplete(
        snapshot,
        subscription_id,
    )
    states_incomplete = _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy states"},
    )
    if restrictive and exemptions_incomplete:
        state = "CONFIGURED_DENY_EXEMPTIONS_UNREADABLE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A readable restrictive Deny is configured, but exemption evidence is incomplete."
        )
    elif restrictive:
        state = (
            "CONFIGURED_DENY_ALL_MODELS"
            if semantics == "approved-models"
            and all(
                not trace["parameters"].get("allowedPublishers")
                and not trace["parameters"].get("allowedAssetIds")
                for trace in restrictive
            )
            else "CONFIGURED_RESTRICTIVE_DENY"
        )
        status = "PASS" if state != "CONFIGURED_DENY_ALL_MODELS" else "REVIEW"
        severity = "INFO" if status == "PASS" else "HIGH"
        conclusion = (
            "Readable Deny assignment has meaningful restrictive parameters."
            if status == "PASS"
            else "Readable Deny assignment has empty allowlists and would deny every model deployment."
        )
    elif unresolved_effects:
        state = "UNKNOWN_EFFECT_OVERRIDE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A model-governance assignment has an unresolved effect "
            "or definition-version override."
        )
    elif scoped_effects:
        state = "CONFIGURED_SCOPED_OR_CONDITIONAL_EFFECT"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A location- or version-scoped override changes model "
            "governance for only part of the assignment scope."
        )
    elif nonrestrictive:
        state = "DENY_EFFECT_WITH_NO_RESTRICTION"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "Effect is Deny, but both eligibility booleans are false, so the policy imposes no "
            "model eligibility restriction."
        )
    elif targeted_denies or uncertain:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL_DENY"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "A Deny assignment is visible, but scope, selectors, exclusions, exemptions, "
            "or unresolved parameters prevent a subscription-wide model restriction conclusion."
        )
    elif inactive:
        state = "CONFIGURED_NOT_ENFORCED"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "Model-governance assignment configuration is visible, but it is Disabled or "
            "uses DoNotEnforce."
        )
    elif unreadable_universal:
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = (
            "A relevant assignment was retained, but its definition "
            "or initiative member was unreadable."
        )
    elif unreadable:
        state = "CONFIGURED_TARGETED_OR_CONDITIONAL_DENY"
        status = "REVIEW"
        severity = "MEDIUM"
        conclusion = (
            "An unreadable assignment exists only at a narrower scope "
            "and cannot establish a subscription-wide model restriction."
        )
    elif _policy_configuration_incomplete(snapshot, subscription_id):
        state = "UNKNOWN_PARTIAL_EVIDENCE"
        status = "UNKNOWN"
        severity = "HIGH"
        conclusion = "Policy evidence is incomplete."
    else:
        state = "NO_RESTRICTIVE_DENY_EVIDENCE"
        status = "REVIEW"
        severity = "LOW"
        conclusion = (
            "No readable restrictive Deny is proven. AIxSec does not assume a customer model allowlist."
        )
    return {
        "decision_id": _decision_id(subscription_id, semantics, "model"),
        "subscription_id": subscription_id,
        "subscription_name": subscription_name,
        "scenario": semantics,
        "title": title,
        "category": "model-governance",
        "decision_state": state,
        "would_deny": (
            True if restrictive and not exemptions_incomplete else None
        ),
        "status": status,
        "severity": severity,
        "conclusion": conclusion,
        "current_posture": {},
        "traces": traces,
        "policy_state_evidence": _policy_states_for_traces(states, traces),
        "policy_state_complete": not states_incomplete,
        "limits": [
            "No model deployment was attempted and no customer allowlist is invented.",
            *(
                [
                    "PolicyResources state collection is incomplete; current compliance state remains unverified."
                ]
                if states_incomplete
                else []
            ),
        ],
        "action": "Review exact publishers, asset prefixes, and eligibility toggles.",
        "verify": "Azure portal > Policy > Assignment parameters and Foundry model catalog IDs.",
        "references": [REFERENCES["model_policy"]],
    }


def _trace_targets_kind(trace: dict[str, Any], kind: str) -> bool:
    definition_id = str(trace.get("definition_id", "")).lower()
    definition_guid = definition_id.rstrip("/").rsplit("/", 1)[-1]
    search_ids = {
        POLICY_IDS["search_public_disable"],
        POLICY_IDS["search_public_modify"],
        POLICY_IDS["search_local_auth"],
        POLICY_IDS["search_local_auth_modify"],
        POLICY_IDS["search_private_link_sku"],
        POLICY_IDS["search_private_endpoint"],
        POLICY_IDS["search_diagnostics"],
    }
    ml_ids = {
        POLICY_IDS["ml_public_disable"],
        POLICY_IDS["ml_public_modify"],
    }
    cognitive_ids = {
        POLICY_IDS["network_restrict"],
        POLICY_IDS["public_disable_modify"],
        POLICY_IDS["public_disable_legacy"],
        POLICY_IDS["local_auth"],
        POLICY_IDS["managed_identity"],
        POLICY_IDS["private_endpoint"],
        POLICY_IDS["private_endpoint_audit"],
        POLICY_IDS["diagnostics"],
        POLICY_IDS["diagnostics_audit"],
    }
    lowered_kind = kind.lower()
    if definition_guid in search_ids:
        return lowered_kind == "search"
    if definition_guid in ml_ids:
        return lowered_kind == "machinelearning"
    if definition_guid in cognitive_ids:
        return lowered_kind in {"aiservices", "openai"}
    target_types = {
        str(item).lower()
        for item in trace.get("target_resource_types", []) or []
    }
    expected_type = {
        "search": "microsoft.search/searchservices",
        "machinelearning": "microsoft.machinelearningservices/workspaces",
        "aiservices": "microsoft.cognitiveservices/accounts",
        "openai": "microsoft.cognitiveservices/accounts",
    }.get(lowered_kind)
    if target_types and expected_type not in target_types:
        return False
    target_kinds = {
        str(item).lower() for item in trace.get("target_kinds", []) or []
    }
    if target_kinds:
        return kind.lower() in target_kinds
    parameters = trace.get("parameters", {})
    target_kinds = parameters.get("kinds") or parameters.get("allowedKinds")
    if isinstance(target_kinds, list):
        return kind.lower() in {str(item).lower() for item in target_kinds}
    return True


def _trace_may_have_semantics(
    trace: dict[str, Any],
    expected: set[str],
) -> bool:
    semantics = str(trace.get("semantics") or "")
    if semantics != "unreadable":
        return semantics in expected
    definition_id = str(
        trace.get("definition_id") or ""
    ).lower()
    definition_guid = (
        definition_id.rstrip("/").rsplit("/", 1)[-1]
    )
    catalog_entry = BUILTIN_CATALOG.get(definition_guid)
    if catalog_entry is None:
        return True
    return catalog_entry[0] in expected


def _trace_is_universal(trace: dict[str, Any], subscription_id: str) -> bool:
    if not _trace_scope_is_universal(
        trace,
        subscription_id,
    ):
        return False
    if trace.get("semantics") == "unsupported":
        return False
    if trace.get("definition_version_consistent") is False:
        return False
    unresolved_parameters = set(
        trace.get("parameters", {}).get(
            "__unresolved_parameters",
            [],
        )
        or []
    )
    if trace.get(
        "effect_parameter_overridden_globally"
    ):
        unresolved_parameters.discard(
            trace.get("effect_parameter_name")
        )
    if unresolved_parameters:
        return False
    return True


def _trace_scope_is_universal(
    trace: dict[str, Any],
    subscription_id: str,
) -> bool:
    if str(trace.get("enforcement_mode", "")).lower() == "donotenforce":
        return False
    if trace.get("resource_selectors"):
        return False
    if any(
        _not_scope_intersects_subscription(str(scope), subscription_id)
        for scope in trace.get("not_scopes", []) or []
    ):
        return False
    assignment_scope = str(trace.get("assignment_scope", "")).lower().rstrip("/")
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    if (
        assignment_scope != subscription_scope
        and "/providers/microsoft.management/managementgroups/" not in assignment_scope
    ):
        return False
    active_exemptions = [
        exemption
        for exemption in trace.get("exemptions", [])
        if exemption.get("applies_to_member") and not exemption.get("expired")
    ]
    if any(
        _exemption_intersects_subscription(exemption, subscription_id)
        for exemption in active_exemptions
    ):
        return False
    return True


def _not_scope_intersects_subscription(
    scope: str,
    subscription_id: str,
) -> bool:
    normalized = scope.lower().rstrip("/")
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    return (
        not normalized
        or "/providers/microsoft.management/managementgroups/" in normalized
        or normalized == subscription_scope
        or normalized.startswith(subscription_scope + "/")
    )


def _exemption_intersects_subscription(
    exemption: dict[str, Any],
    subscription_id: str,
) -> bool:
    normalized = str(exemption.get("scope", "")).lower().rstrip("/")
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    if not normalized:
        return True
    if normalized == subscription_scope or normalized.startswith(
        subscription_scope + "/"
    ):
        return True
    if "/providers/microsoft.management/managementgroups/" not in normalized:
        return False
    observed_scopes = {
        str(scope).lower().rstrip("/")
        for scope in exemption.get("observed_at_scopes", []) or []
    }
    observed_subscription_scopes = {
        scope for scope in observed_scopes if "/subscriptions/" in scope
    }
    if not observed_subscription_scopes:
        return True
    return (
        subscription_scope in observed_subscription_scopes
        or any(
            scope.startswith(subscription_scope + "/")
            for scope in observed_subscription_scopes
        )
    )


def _current_network_posture(
    resources: list[dict[str, Any]],
    kind: str,
) -> dict[str, Any]:
    if kind.lower() == "search":
        relevant = [
            resource
            for resource in resources
            if str(resource.get("type", "")).lower()
            == "microsoft.search/searchservices"
        ]
    elif kind.lower() == "machinelearning":
        relevant = [
            resource
            for resource in resources
            if str(resource.get("type", "")).lower()
            == "microsoft.machinelearningservices/workspaces"
        ]
    else:
        relevant = [
            resource
            for resource in resources
            if str(resource.get("type", "")).lower()
            == "microsoft.cognitiveservices/accounts"
            and str(resource.get("kind", "")).lower() == kind.lower()
        ]
    result = {
        "resource_count": len(relevant),
        "unrestricted_public": 0,
        "selected_networks": 0,
        "public_enabled_firewall_unresolved": 0,
        "public_disabled": 0,
        "contradictory": 0,
        "malformed": 0,
        "unresolved": 0,
        "resources": [],
    }
    for resource in relevant:
        network = resource_network_posture(resource)
        posture = str(network["posture"])
        result[posture.replace("-", "_")] += 1
        result["resources"].append(
            {
                "id": resource.get("id"),
                "name": resource.get("name"),
                **network,
            }
        )
    return result


def _policy_states_for_traces(
    states: list[dict[str, Any]],
    traces: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    result = []
    for state in states:
        for trace in traces:
            if (
                str(state.get("policyAssignmentId", "")).lower()
                != str(trace.get("assignment_id", "")).lower()
            ):
                continue
            state_definition = str(state.get("policyDefinitionId", "")).lower()
            trace_definition = str(trace.get("definition_id", "")).lower()
            if not state_definition or state_definition != trace_definition:
                continue
            trace_reference = trace.get("policy_definition_reference_id")
            state_reference = state.get("policyDefinitionReferenceId")
            if str(state_reference or "") != str(trace_reference or ""):
                continue
            if not _state_relevant_to_trace(state, trace):
                continue
            result.append(state)
            break
    return result


def _state_relevant_to_trace(
    state: dict[str, Any],
    trace: dict[str, Any],
) -> bool:
    resource_id = str(state.get("resourceId", "")).lower()
    if not resource_id:
        return False
    definition_guid = (
        str(trace.get("definition_id", "")).lower().rstrip("/").rsplit("/", 1)[-1]
    )
    if definition_guid in {
        POLICY_IDS["search_public_disable"],
        POLICY_IDS["search_public_modify"],
        POLICY_IDS["search_local_auth"],
        POLICY_IDS["search_local_auth_modify"],
        POLICY_IDS["search_private_link_sku"],
        POLICY_IDS["search_private_endpoint"],
        POLICY_IDS["search_diagnostics"],
    }:
        return "/providers/microsoft.search/" in resource_id
    if definition_guid in {
        POLICY_IDS["ml_public_disable"],
        POLICY_IDS["ml_public_modify"],
    }:
        return "/providers/microsoft.machinelearningservices/" in resource_id
    target_types = {
        str(item).lower()
        for item in trace.get("target_resource_types", []) or []
    }
    if target_types:
        return any(
            f"/providers/{resource_type}/" in resource_id
            for resource_type in target_types
            if "/" in resource_type
        )
    return "/providers/microsoft.cognitiveservices/" in resource_id


def _policy_configuration_incomplete(
    snapshot: dict[str, Any],
    subscription_id: str,
) -> bool:
    return _policy_component_incomplete(
        snapshot,
        subscription_id,
        {
            "azure policy assignments",
        },
    )


def _policy_component_incomplete(
    snapshot: dict[str, Any],
    subscription_id: str,
    components: set[str],
) -> bool:
    return any(
        str(gap.get("component", "")).lower() in components
        and _policy_gap_applies_to_subscription(
            snapshot,
            str(gap.get("scope", "")),
            subscription_id,
        )
        for gap in snapshot.get("coverage_gaps", []) or []
    )


def _policy_exemptions_incomplete(
    snapshot: dict[str, Any],
    subscription_id: str,
) -> bool:
    subscription_scope = (
        f"/subscriptions/{subscription_id}".lower()
    )
    complete_subscription_source = any(
        str(source.get("component") or "").lower()
        == "azure policy exemptions"
        and str(source.get("scope") or "")
        .strip()
        .rstrip("/")
        .lower()
        == subscription_scope
        and source.get("complete") is True
        and "filter=atscope" not in str(
            source.get("url") or ""
        ).lower()
        for source in snapshot.get("sources", []) or []
    )
    if complete_subscription_source:
        return False
    return _policy_component_incomplete(
        snapshot,
        subscription_id,
        {"azure policy exemptions"},
    )


def _policy_gap_applies_to_subscription(
    snapshot: dict[str, Any],
    gap_scope: str,
    subscription_id: str,
) -> bool:
    normalized = gap_scope.strip().rstrip("/").lower()
    if not normalized:
        return True
    bare_scopes = {
        item.strip().strip("/").lower()
        for item in normalized.split(",")
        if item.strip()
    }
    if subscription_id.lower() in bare_scopes:
        return True
    subscription_scope = f"/subscriptions/{subscription_id}".lower()
    if normalized == subscription_scope:
        return True
    if normalized.startswith(subscription_scope + "/"):
        return False
    if (
        "/providers/microsoft.management/managementgroups/"
        not in normalized
    ):
        return False
    ancestor_ids: set[str] = set()
    for subscription in snapshot.get("subscriptions", []) or []:
        if str(
            subscription.get("subscriptionId") or ""
        ).lower() != subscription_id.lower():
            continue
        for item in (
            subscription.get("managementGroupAncestorsChain") or []
        ):
            if not isinstance(item, dict):
                continue
            value = str(
                item.get("id") or item.get("name") or ""
            ).strip()
            if not value:
                continue
            ancestor_ids.add(
                value.rstrip("/").lower()
                if value.startswith("/")
                else (
                    "/providers/microsoft.management/"
                    f"managementgroups/{value}"
                ).lower()
            )
    return normalized in ancestor_ids


def _definition_targets_other_ai(trace: dict[str, Any]) -> bool:
    target_types = {
        str(item).lower()
        for item in trace.get("target_resource_types", []) or []
    }
    ai_types = {
        "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices",
        "microsoft.machinelearningservices/workspaces",
    }
    if not target_types.intersection(ai_types):
        return False
    fields = {
        str(item).lower() for item in trace.get("condition_fields", []) or []
    }
    return any(
        field == "location"
        or field == "sku.name"
        or field.endswith("/locations")
        or field.endswith("/skus")
        for field in fields
    )


def _parameter_expression(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"\[parameters\('([^']+)'\)\]", value, flags=re.IGNORECASE)
    return match.group(1) if match else None


def _policy_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _subscription_id(scope: str) -> str | None:
    match = re.search(
        r"/subscriptions/([^/?]+)",
        scope,
        flags=re.IGNORECASE,
    )
    return match.group(1) if match else None


def _parent_scope(resource_id: str) -> str:
    lowered = resource_id.lower()
    marker = "/providers/microsoft.authorization/"
    index = lowered.find(marker)
    return resource_id[:index] if index >= 0 else resource_id


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _decision_id(*parts: str) -> str:
    return "policy-" + hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
